//! Checks a parsed script against the language and the target host, and
//! produces a typed tree for the IR stage.
//!
//! It only accepts what the compiler can generate code for. Features planned
//! for later get an "isn't supported yet" error rather than "unknown", so a
//! user can tell a typo from a missing feature.

pub mod pattern;
pub mod target;
pub mod tracepoint;

use std::time::Duration;

use crate::format;
use crate::protocol::Value;
use crate::syntax::ast::{self, AssignOp, BinaryOp, ExprKind, Place, StmtKind, UnaryOp};
use crate::syntax::diagnostic::{Code, Diagnostic};
use crate::syntax::span::{Source, Span};
use pattern::Pattern;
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
    /// Every pair. [`TypedStmt::PairStart`] and [`TypedStmt::PairEnd`]
    /// index into this.
    pub pairs: Vec<PairInfo>,
}

/// A pair: its name, the types of its key, and the values it keeps at the
/// start, which are integers or strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairInfo {
    pub name: String,
    pub key: Vec<Type>,
    pub captures: Vec<String>,
    /// The type of each kept value.
    pub capture_types: Vec<Type>,
    /// Whether starts for one key stack up: `pair nested`.
    pub nested: bool,
    /// How many `NAME:end` blocks it has.
    pub handlers: usize,
    /// The probes it starts and ends at, wildcards expanded.
    pub start: Vec<String>,
    pub end: Vec<String>,
    pub span: Span,
}

/// One `NAME:end` block, run by the pair's end probe if its predicate holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handler {
    pub predicate: Option<TypedExpr>,
    pub stmts: Vec<TypedStmt>,
    pub span: Span,
}

/// A `printf` format and the types of its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatInfo {
    /// The format string as written, after escapes.
    pub text: String,
    pub args: Vec<Type>,
}

/// The most arguments one `printf` can take.
pub const MAX_PRINTF_ARGS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedBlock {
    pub kind: BlockKind,
    /// Empty for `BEGIN` and `END`.
    pub attach: Vec<AttachPoint>,
    pub predicate: Option<TypedExpr>,
    pub stmts: Vec<TypedStmt>,
    /// The bytes each scratch variable needs, by [`TypedExprKind::Var`] id:
    /// 8 for integers, and the longest string rounded up to 8.
    pub vars: Vec<u32>,
    pub span: Span,
}

/// The most bytes one block's scratch variables can take together.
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
    /// `BEGIN` and `END` always will. `interval` blocks do for now, but
    /// could become kernel timers without changing what scripts mean.
    pub fn in_userspace(self) -> bool {
        self != BlockKind::Probe
    }
}

/// The shortest period an `interval` probe can have.
pub const MIN_INTERVAL: Duration = Duration::from_millis(10);
/// The longest, which is also the longest a run can last.
pub const MAX_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Where a block's program gets attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachPoint {
    Tracepoint {
        category: String,
        name: String,
        span: Span,
    },
    /// A kernel function's entry or return.
    Function {
        function: String,
        probe: FunctionProbe,
        span: Span,
    },
    /// `usdt:BINARY:PROVIDER:NAME`: one site of a USDT probe, at `offset`
    /// bytes into the file.
    Usdt {
        binary: String,
        provider: String,
        name: String,
        offset: u64,
        span: Span,
    },
    /// `profile:hz:N` and the like: a timer on every CPU.
    Profile { rate: ProfileRate, span: Span },
    /// `uprobe:BINARY:SYMBOL`, or `uretprobe:...` if `ret`: a function in a
    /// program or library, at `offset` bytes into the file.
    User {
        binary: String,
        symbol: String,
        offset: u64,
        ret: bool,
        span: Span,
    },
}

/// How often a profile probe fires on each CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRate {
    /// Times a second, which the kernel spreads evenly.
    Hz(u64),
    /// Once per this many nanoseconds of CPU time.
    Period(u64),
}

/// The most often a profile probe may fire on each CPU, in times a second.
pub const MAX_PROFILE_HZ: u64 = 1000;

/// The ways to trace a kernel function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionProbe {
    /// A kprobe at the function's entry: it sees the arguments, from the
    /// registers that carry them.
    Kprobe,
    /// A kprobe at the function's return: it sees the return value only.
    Kretprobe,
    /// A BPF trampoline at the function's entry: cheaper than a kprobe,
    /// and it sees every argument.
    Fentry,
    /// A trampoline at the function's return: it sees the arguments and
    /// the return value.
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

    /// Whether one program serves a single function only: a trampoline is
    /// loaded for its function.
    pub fn one_function_per_program(self) -> bool {
        matches!(self, FunctionProbe::Fentry | FunctionProbe::Fexit)
    }
}

impl AttachPoint {
    /// The probe as a script would name it, such as
    /// `tracepoint:sched:sched_switch` or `kprobe:vfs_read`.
    pub fn name(&self) -> String {
        match self {
            AttachPoint::Tracepoint { category, name, .. } => {
                format!("tracepoint:{category}:{name}")
            }
            AttachPoint::Function {
                function, probe, ..
            } => format!("{}:{function}", probe.name()),
            AttachPoint::User {
                binary,
                symbol,
                ret,
                ..
            } => format!(
                "{}:{binary}:{symbol}",
                if *ret { "uretprobe" } else { "uprobe" }
            ),
            AttachPoint::Usdt {
                binary,
                provider,
                name,
                ..
            } => format!("usdt:{binary}:{provider}:{name}"),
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

    /// Whether each attach point of this kind gets a program of its own:
    /// trampolines are loaded for one function, and each USDT site has its
    /// own argument locations.
    pub fn one_per_program(&self) -> bool {
        match self {
            AttachPoint::Function { probe, .. } => probe.one_function_per_program(),
            AttachPoint::Usdt { .. } => true,
            _ => false,
        }
    }

    /// The probe in the script that this came from.
    pub fn span(&self) -> Span {
        match self {
            AttachPoint::Tracepoint { span, .. }
            | AttachPoint::Function { span, .. }
            | AttachPoint::User { span, .. }
            | AttachPoint::Usdt { span, .. }
            | AttachPoint::Profile { span, .. } => *span,
        }
    }

    /// The kind of probe, such as `tracepoint`. A program's attach points
    /// all have the same kind, since each kind gives a program a different
    /// context.
    pub fn kind(&self) -> &'static str {
        match self {
            AttachPoint::Tracepoint { .. } => "tracepoint",
            AttachPoint::Function { probe, .. } => probe.name(),
            AttachPoint::User { ret: false, .. } => "uprobe",
            AttachPoint::User { ret: true, .. } => "uretprobe",
            AttachPoint::Usdt { .. } => "usdt",
            AttachPoint::Profile { .. } => "profile",
        }
    }
}

/// An index into [`TypedScript::maps`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapId(pub usize);

/// A map's name, key and value, as fixed by its first use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapInfo {
    /// `None` for the anonymous map `@`.
    pub name: Option<String>,
    /// The type of each key part. Empty for a map with no key, like `@x`.
    pub key: Vec<Type>,
    pub value: MapValue,
    /// Where the map is first used, for error notes.
    pub span: Span,
}

impl MapInfo {
    /// The map's name as written in a script: `@` or `@name`.
    pub fn display_name(&self) -> String {
        map_name(&self.name)
    }
}

/// What a map's values hold.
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
    /// How many values fell in each power-of-two bucket, from `hist(x)`.
    Hist { signed: bool },
    /// The value last assigned, as in `@start[tid] = nsecs`. Unlike the
    /// aggregates, it is shared by all CPUs, so a probe can read it back.
    Value { signed: bool },
}

impl MapValue {
    /// How the value is written in a script, such as `count()` or
    /// `sum(int)`.
    pub fn name(self) -> String {
        let (function, signed) = match self {
            MapValue::Count => return "count()".to_string(),
            MapValue::Sum { signed } => ("sum", signed),
            MapValue::Min { signed } => ("min", signed),
            MapValue::Max { signed } => ("max", signed),
            MapValue::Avg { signed } => ("avg", signed),
            MapValue::Hist { signed } => ("hist", signed),
            MapValue::Value { signed } => return Type::Int { signed }.name().to_string(),
        };
        format!("{function}({})", Type::Int { signed }.name())
    }

    /// Whether the values are signed. Counts aren't.
    pub fn is_signed(self) -> bool {
        match self {
            MapValue::Count => false,
            MapValue::Sum { signed }
            | MapValue::Min { signed }
            | MapValue::Max { signed }
            | MapValue::Avg { signed }
            | MapValue::Hist { signed }
            | MapValue::Value { signed } => signed,
        }
    }

    // The same function with values of both signednesses becomes signed.
    fn unify(self, other: MapValue) -> Option<MapValue> {
        use MapValue::*;
        Some(match (self, other) {
            (Count, Count) => Count,
            (Sum { signed: a }, Sum { signed: b }) => Sum { signed: a || b },
            (Min { signed: a }, Min { signed: b }) => Min { signed: a || b },
            (Max { signed: a }, Max { signed: b }) => Max { signed: a || b },
            (Avg { signed: a }, Avg { signed: b }) => Avg { signed: a || b },
            (Hist { signed: a }, Hist { signed: b }) => Hist { signed: a || b },
            (Value { signed: a }, Value { signed: b }) => Value { signed: a || b },
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    /// A 64-bit integer. Its signedness decides how it compares, divides,
    /// shifts right and prints.
    Int { signed: bool },
    /// A NUL-padded string of exactly `len` bytes, such as `comm`.
    Str { len: usize },
    /// A stack trace: `kstack`, or `ustack` if `user`. It can only be a map
    /// key. In the kernel it is 8 bytes: the stack's id in the stack map,
    /// with the process ID above it for a user stack. Userspace names the
    /// frames when it reads the map.
    Stack { user: bool },
}

impl Type {
    pub const I64: Type = Type::Int { signed: true };
    pub const U64: Type = Type::Int { signed: false };

    /// A short name for listings, such as `int`, `uint` or `string[16]`.
    pub fn name(self) -> String {
        match self {
            Type::Int { signed: true } => "int".to_string(),
            Type::Int { signed: false } => "uint".to_string(),
            Type::Str { len } => format!("string[{len}]"),
            Type::Stack { user: false } => "kstack".to_string(),
            Type::Stack { user: true } => "ustack".to_string(),
        }
    }

    /// A description for error messages, such as "an integer".
    pub fn describe(self) -> String {
        match self {
            Type::Int { .. } => "an integer".to_string(),
            Type::Str { len } => format!("a string of up to {len} bytes"),
            Type::Stack { user: false } => "a kernel stack".to_string(),
            Type::Stack { user: true } => "a user stack".to_string(),
        }
    }

    pub fn is_int(self) -> bool {
        matches!(self, Type::Int { .. })
    }

    pub fn is_signed(self) -> bool {
        self == Type::I64
    }

    // The type that can hold values of both `self` and `other`, if any.
    // Integers of different signedness give a signed integer.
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
    /// `delete(@map[keys])`: removes one key from a keyed map.
    Delete {
        map: MapId,
        keys: Vec<TypedExpr>,
        span: Span,
    },
    /// `$name = value`, with the variable's id in [`TypedBlock::vars`].
    Let {
        var: usize,
        value: TypedExpr,
        span: Span,
    },
    /// `@map[keys] = count()`, or `sum(value)` and the like. The map's
    /// [`MapValue`] says which. `value` is `None` for `count()`.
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
    /// `exit()`: stop the run once userspace sees this, and skip the rest of
    /// the block.
    Exit { span: Span },
    /// Records when pair `pair` started for `keys`, with the values it
    /// keeps. Made for the pair's start probe.
    PairStart {
        pair: usize,
        keys: Vec<TypedExpr>,
        captures: Vec<TypedExpr>,
        span: Span,
    },
    /// Ends pair `pair` for `keys`: finds and removes its start, sets
    /// `vars` to the nanoseconds since then and each kept value, and runs
    /// each handler whose predicate holds. Made for the pair's end probe.
    PairEnd {
        pair: usize,
        keys: Vec<TypedExpr>,
        vars: Vec<usize>,
        handlers: Vec<Handler>,
        span: Span,
    },
    /// `print(@map)`: print the map now. Userspace only, for now.
    Print { map: MapId, span: Span },
    /// `print(open(NAME))`: print pair `pair`'s open starts, with their
    /// ages. Userspace only.
    PrintOpen { pair: usize, span: Span },
    /// `clear(@map)`: remove every entry. Userspace only, for now.
    Clear { map: MapId, span: Span },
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
    /// A string literal's bytes, without a NUL. Its type's length counts
    /// the NUL.
    Str(Vec<u8>),
    Builtin(Builtin),
    /// An integer tracepoint argument of `size` bytes at `offset` in the
    /// context. Pointers are integers here too.
    Arg {
        offset: u32,
        size: u32,
    },
    /// The value of `@map[keys]`, a map of assigned values, or 0 if the
    /// key isn't there.
    MapRead {
        map: MapId,
        keys: Vec<TypedExpr>,
    },
    /// `size` bytes of memory at `ptr + offset`, read with
    /// `bpf_probe_read_user` if `user`, else the kernel version, as an
    /// integer. A read that faults gives 0.
    Load {
        ptr: Box<TypedExpr>,
        offset: u32,
        size: u32,
        user: bool,
    },
    /// The address of the program's context, for reading trampoline
    /// arguments with [`TypedExprKind::Load`]: a direct load would give
    /// the verifier a typed pointer that it won't let us compute with.
    Context,
    /// A `char[len]` tracepoint argument at `offset`, as a string.
    CharArrayArg {
        offset: u32,
        len: u32,
    },
    /// `str(ptr)`: the NUL-terminated string at an address, read with
    /// `bpf_probe_read_user_str` if `user`, else the kernel version. The
    /// length is in the expression's type.
    ReadStr {
        ptr: Box<TypedExpr>,
        user: bool,
    },
    /// A scratch variable, by its id in [`TypedBlock::vars`]. Its type is
    /// the one it was last set to.
    Var(usize),
    Unary {
        op: UnaryOp,
        operand: Box<TypedExpr>,
    },
    /// Comparisons and `&&`/`||` give 0 or 1.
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
    /// The task's cgroup v2 ID.
    Cgroup,
    /// The current `struct task_struct *`. Typed from BTF, so the checker
    /// makes it a kernel place, and `curtask->...` reads its members.
    CurTask,
    /// The traced function's name. Like `probe`, the checker replaces it
    /// with a string constant.
    Func,
    /// The kernel stack, as a [`Type::Stack`].
    KStack,
    /// The user stack and process ID, as a [`Type::Stack`].
    UStack,
    /// The probe that fired, as the script would name it, such as
    /// `tracepoint:sched:sched_switch`. The checker replaces it with a
    /// string constant, splitting a block with several probes into one per
    /// probe, so later stages never see it.
    Probe,
}

/// The length of `probe`'s string type, NUL included. Real tracepoint names
/// are at most about 60 bytes; longer ones are refused.
pub const PROBE_LEN: usize = 64;

/// The length of `comm`, the kernel's `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;

const BUILTINS: [(&str, Builtin, Type); 13] = [
    ("pid", Builtin::Pid, Type::U64),
    ("nsecs", Builtin::Nsecs, Type::U64),
    ("elapsed", Builtin::Elapsed, Type::U64),
    ("uid", Builtin::Uid, Type::U64),
    ("gid", Builtin::Gid, Type::U64),
    ("cgroup", Builtin::Cgroup, Type::U64),
    ("func", Builtin::Func, Type::Str { len: PROBE_LEN }),
    ("kstack", Builtin::KStack, Type::Stack { user: false }),
    ("ustack", Builtin::UStack, Type::Stack { user: true }),
    ("cpu", Builtin::Cpu, Type::U64),
    ("tid", Builtin::Tid, Type::U64),
    ("comm", Builtin::Comm, Type::Str { len: COMM_LEN }),
    ("probe", Builtin::Probe, Type::Str { len: PROBE_LEN }),
];

// Names we plan to support, so they get "isn't supported yet" instead of
// "unknown".
const LATER_BUILTINS: [&str; 1] = ["username"];
// Functions that are statements of their own, and give no value.
const STATEMENTS: [&str; 5] = ["printf", "print", "clear", "delete", "exit"];

/// How many bytes `str()` reads unless told otherwise, and the most it can
/// be told to read.
pub const DEFAULT_STR_LEN: usize = 64;
pub const MAX_STR_LEN: usize = 256;
const LATER_PROBES: [&str; 1] = ["hardware"];

// The probe types this version supports.
const PROBE_KINDS: [&str; 12] = [
    "tracepoint",
    "kprobe",
    "kretprobe",
    "fentry",
    "fexit",
    "uprobe",
    "uretprobe",
    "usdt",
    "profile",
    "interval",
    "BEGIN",
    "END",
];

// The most argument slots a trampoline passes a program.
const MAX_TRAMPOLINE_SLOTS: u32 = 12;

/// A kernel function's arguments and return value as a `kind` probe sees
/// them, or why it can't.
pub type FunctionFields = (Result<Vec<Field>, String>, Result<Field, String>);

/// The arguments and return value of `function`, with signature `sig`, as a
/// `kind` probe sees them.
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
    // A trampoline passes each argument in one or more 8-byte slots of an
    // array, followed by the return value.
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

/// A USDT argument as a field: its place, size and signedness come from
/// the note.
pub fn usdt_field(index: usize, arg: &crate::usdt::Arg) -> Field {
    use crate::usdt::Location;
    let kind = match (arg.size, arg.signed) {
        // An unsigned 64-bit value may be a pointer, for `str()`.
        (8, false) => FieldKind::Pointer,
        (size, signed) => FieldKind::Int { size, signed },
    };
    let (offset, source, kind) = match arg.location {
        Ok(Location::Register(offset)) => (offset, FieldSource::Context, kind),
        Ok(Location::Memory { base, offset }) => {
            (base, FieldSource::UserMemory { disp: offset }, kind)
        }
        Ok(Location::Constant(value)) => (0, FieldSource::Constant(value), kind),
        Err(_) => (
            0,
            FieldSource::Context,
            FieldKind::Unsupported("USDT operands of this form"),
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

// Whether `$name` is a script argument: `$1` and on, or `$#`.
fn is_param(name: &str) -> bool {
    name == "#" || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
}

// A script argument as an integer: decimal or 0x hex, with an optional `-`.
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

// `(u32)x` and the like: masks an unsigned value to its size, or shifts a
// signed one up and back down to extend its sign.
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

/// A user function's arguments and return value: registers, without types.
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
            // A pointer, as far as `str()` is concerned, and a number
            // otherwise.
            register(format!("arg{i}"), offset, FieldKind::Pointer)
        })
        .collect();
    (
        Ok(fields),
        Err("only kretprobe, fexit and uretprobe blocks have `retval`".to_string()),
    )
}

// A value with a type from the kernel's BTF, and where it is.
struct KernelPlace {
    place: Location,
    ty: crate::btf::TypeId,
}

enum Location {
    // Already read, such as a register.
    Value(TypedExpr),
    // In kernel memory, `offset` bytes past the address `ptr` gives.
    Memory { ptr: TypedExpr, offset: u32 },
}

impl KernelPlace {
    fn value(field: &Field, ty: crate::btf::TypeId, span: Span) -> KernelPlace {
        let (kind, ty_) = field_value(field);
        KernelPlace {
            place: Location::Value(TypedExpr {
                kind,
                ty: ty_,
                span,
            }),
            ty,
        }
    }

    // The integer of `size` bytes at this place. Its signedness is left to
    // the caller.
    fn load(self, size: u32, span: Span) -> TypedExpr {
        match self.place {
            Location::Value(value) => value,
            Location::Memory { ptr, offset } => TypedExpr {
                kind: TypedExprKind::Load {
                    ptr: Box::new(ptr),
                    offset,
                    size,
                    user: false,
                },
                ty: Type::U64,
                span,
            },
        }
    }
}

// `ptr + offset`, as an address.
fn offset_by(ptr: TypedExpr, offset: u32) -> TypedExpr {
    if offset == 0 {
        return ptr;
    }
    let span = ptr.span;
    TypedExpr {
        kind: TypedExprKind::Binary {
            op: BinaryOp::Add,
            lhs: Box::new(ptr),
            rhs: Box::new(TypedExpr {
                kind: TypedExprKind::Int(offset.into()),
                ty: Type::U64,
                span,
            }),
        },
        ty: Type::U64,
        span,
    }
}

// The value of an argument or return value, as an expression and its type.
fn field_value(field: &Field) -> (TypedExprKind, Type) {
    let span = Span::new(0, 0);
    let int = || match field.kind {
        FieldKind::Int { size, signed } => (size, signed),
        FieldKind::Pointer => (8, false),
        _ => unreachable!("only tracepoint fields are char arrays or unsupported"),
    };
    match field.source {
        FieldSource::Context => {}
        FieldSource::Slot => {
            let (size, signed) = int();
            let context = TypedExpr {
                kind: TypedExprKind::Context,
                ty: Type::U64,
                span,
            };
            return (
                TypedExprKind::Load {
                    ptr: Box::new(context),
                    offset: field.offset,
                    size,
                    user: false,
                },
                Type::Int { signed },
            );
        }
        FieldSource::UserMemory { disp } => {
            let (size, signed) = int();
            let base = TypedExpr {
                kind: TypedExprKind::Arg {
                    offset: field.offset,
                    size: 8,
                },
                ty: Type::U64,
                span,
            };
            return (
                TypedExprKind::Load {
                    ptr: Box::new(base),
                    // Added as a 32-bit immediate, so a negative
                    // displacement wraps back.
                    offset: disp as u32,
                    size,
                    user: true,
                },
                Type::Int { signed },
            );
        }
        FieldSource::Constant(value) => {
            let (_, signed) = int();
            return (TypedExprKind::Int(value as u64), Type::Int { signed });
        }
    }
    match field.kind {
        FieldKind::Int { size, signed } => (
            TypedExprKind::Arg {
                offset: field.offset,
                size,
            },
            Type::Int { signed },
        ),
        FieldKind::Pointer => (
            TypedExprKind::Arg {
                offset: field.offset,
                size: 8,
            },
            Type::U64,
        ),
        FieldKind::CharArray { len } => (
            TypedExprKind::CharArrayArg {
                offset: field.offset,
                len,
            },
            Type::Str { len: len as usize },
        ),
        FieldKind::Unsupported(_) => unreachable!("callers refuse these"),
    }
}

// A function argument or return value in a register at `offset` in the
// context, typed from BTF.
fn btf_field(btf: &crate::btf::Btf, name: String, ty: crate::btf::TypeId, offset: u32) -> Field {
    use crate::btf::Kind;
    let kind = match btf.kind(btf.resolve(ty)) {
        Kind::Int { size, signed, .. } | Kind::Enum { size, signed, .. }
            if matches!(size, 1 | 2 | 4 | 8) =>
        {
            FieldKind::Int {
                size: *size,
                signed: *signed,
            }
        }
        Kind::Ptr { .. } => FieldKind::Pointer,
        Kind::Struct(_) | Kind::Union(_) => FieldKind::Unsupported("structs passed by value"),
        Kind::Float { .. } => FieldKind::Unsupported("floating-point values"),
        _ => FieldKind::Unsupported("values of this type"),
    };
    Field {
        name,
        c_type: btf.describe(ty),
        offset,
        kind,
        btf_type: Some(ty),
        source: FieldSource::Context,
    }
}

// Tracepoints that fire very often on a busy host, as globs over
// `CATEGORY:NAME`.
const BUSY_TRACEPOINTS: &[&str] = &[
    "raw_syscalls:*",
    "sched:sched_switch",
    "sched:sched_wakeup*",
    "sched:sched_waking",
    "sched:sched_stat_*",
    "sched:sched_migrate_task",
    "irq:*",
    "timer:*",
    "kmem:*",
    "skb:*",
    "net:*",
    "napi:*",
    "workqueue:*",
    "exceptions:page_fault_*",
    "lock:*",
    "rcu:*",
    "power:cpu_idle",
];

// Kernel functions that run very often, as globs.
const BUSY_FUNCTIONS: &[&str] = &[
    "schedule",
    "__schedule",
    "finish_task_switch*",
    "kmalloc",
    "kmalloc_node*",
    "kmalloc_trace*",
    "__kmalloc",
    "__kmalloc_node*",
    "kfree",
    "kmem_cache_alloc*",
    "kmem_cache_free",
    "__alloc_pages*",
    "_raw_spin_*",
    "ktime_get*",
    "rcu_*",
    "copy_user*",
    "__fdget*",
    "fput",
    "find_vma",
    "handle_mm_fault",
];

/// Warns about each kernel block with no predicate on a probe that fires
/// very often, such as `raw_syscalls:sys_enter`, which slows the whole host
/// down. Not needed with `-p`, which filters every probe.
pub fn busy_probe_warnings(script: &TypedScript) -> Vec<Diagnostic> {
    let busy = |point: &AttachPoint| match point {
        AttachPoint::Tracepoint { category, name, .. } => {
            let full = format!("{category}:{name}");
            BUSY_TRACEPOINTS.iter().any(|g| pattern::glob(g, &full))
        }
        AttachPoint::Function { function, .. } => {
            BUSY_FUNCTIONS.iter().any(|g| pattern::glob(g, function))
        }
        _ => false,
    };
    let mut warnings: Vec<Diagnostic> = Vec::new();
    for block in &script.blocks {
        // A pair's end can't have a predicate; its start is what to filter.
        let is_pair_end = matches!(block.stmts.first(), Some(TypedStmt::PairEnd { .. }));
        if block.kind != BlockKind::Probe || block.predicate.is_some() || is_pair_end {
            continue;
        }
        let Some(point) = block.attach.iter().find(|p| busy(p)) else {
            continue;
        };
        // Blocks split by probe share a span: warn once.
        if warnings.iter().any(|w| w.span == point.span()) {
            continue;
        }
        warnings.push(
            Diagnostic::warning(
                Code::BusyProbe,
                point.span(),
                format!(
                    "`{}` can fire many thousands of times a second, and this block runs every time",
                    point.name()
                ),
            )
            .with_note("add a predicate such as `/pid == 1234/` or `/comm == \"nginx\"/`, use `-p PID`, or pick a narrower probe"),
        );
    }
    warnings
}

/// Refuses a script that attaches to more than `max` probes, pointing at
/// the probe in the script that matched the most.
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
    check_with_params(source, script, target, &[])
}

/// [`check`], with the script's arguments for `$1`, `str($1)` and `$#`.
pub fn check_with_params(
    source: &Source,
    script: &ast::Script,
    target: &dyn Target,
    params: &[String],
) -> Result<Checked, Diagnostic> {
    let mut checker = Checker {
        source,
        target,
        params,
        maps: Vec::new(),
        formats: Vec::new(),
        reading_map: false,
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
    };
    let probes = pair_blocks(script, &LATER_PROBES)?;
    // Check the kernel blocks first, so `print(@m)` in `BEGIN` can refer to
    // a map that a later probe creates.
    let mut blocks: Vec<Option<Vec<TypedBlock>>> = vec![None; probes.len()];
    // Whether each pair's key names the probe, with `func` or `probe`.
    let mut keyed_by_probe = vec![false; script.pairs.len()];
    for userspace in [false, true] {
        for (index, block) in probes.iter().enumerate() {
            if block_kind(block).in_userspace() == userspace {
                let mut split = Vec::new();
                for typed in checker.block(block)? {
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
            &mut checker.warnings,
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
    Ok(Checked {
        script: TypedScript {
            blocks,
            maps: checker.maps,
            formats: checker.formats,
            pairs: checker
                .pairs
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
        warnings: checker.warnings,
    })
}

// Whether `keys` say which probe fired, with `func` or `probe`.
fn names_probe(keys: &[TypedExpr]) -> bool {
    let stmt = TypedStmt::PairStart {
        pair: 0,
        keys: keys.to_vec(),
        captures: Vec::new(),
        span: Span::new(0, 0),
    };
    let mut found = false;
    visit_exprs(std::slice::from_ref(&stmt), None, &mut |e| {
        found |= matches!(
            e.kind,
            TypedExprKind::Builtin(Builtin::Func | Builtin::Probe)
        );
    });
    found
}

// Refuses a pair that starts and ends at the same probe, and warns about
// one whose sides both have several probes but whose key doesn't say
// which fired.
fn check_pair_probes(
    index: usize,
    pair: &ast::Pair,
    blocks: &[TypedBlock],
    keyed_by_probe: bool,
    warnings: &mut Vec<Diagnostic>,
) -> Result<(Vec<String>, Vec<String>), Diagnostic> {
    let side = |start: bool| -> Vec<String> {
        let mut names: Vec<String> = blocks
            .iter()
            .filter(|b| match b.stmts.first() {
                Some(TypedStmt::PairStart { pair, .. }) => start && *pair == index,
                Some(TypedStmt::PairEnd { pair, .. }) => !start && *pair == index,
                _ => false,
            })
            .flat_map(|b| b.attach.iter().map(AttachPoint::name))
            .collect();
        names.sort();
        names.dedup();
        names
    };
    let (starts, ends) = (side(true), side(false));
    if let Some(both) = starts.iter().find(|s| ends.contains(s)) {
        return Err(Diagnostic::new(
            Code::InvalidPair,
            pair.span,
            format!("pair `{}` starts and ends at `{both}`", pair.name),
        )
        .with_note("the kernel doesn't order two programs on one probe, so its end could run before its start"));
    }
    if starts.len() > 1 && ends.len() > 1 && !keyed_by_probe {
        warnings.push(
            Diagnostic::warning(
                Code::AmbiguousPair,
                pair.span,
                format!(
                    "pair `{}` has {} start probes and {} end probes, so a start at one can end at another",
                    pair.name,
                    starts.len(),
                    ends.len()
                ),
            )
            .with_note("add `func` to the key to match each function's start with its own return, as in `[tid, func]`"),
        );
    }
    Ok((starts, ends))
}

/// The most pairs a script can have.
pub const MAX_PAIRS: usize = 16;
/// The most starts a nested pair keeps open for one key.
pub const MAX_NESTING: u32 = 8;
/// The most values a pair can keep.
pub const MAX_CAPTURES: usize = 8;

// The script's blocks in source order, with each pair's `NAME:end`
// handlers taken out and two blocks made for each pair: one for its start
// probe, where it is declared, and one for its end probe, which runs the
// handlers, where the last of them is.
fn pair_blocks(
    script: &ast::Script,
    later_probes: &[&str],
) -> Result<Vec<ast::ProbeBlock>, Diagnostic> {
    if let Some(pair) = script.pairs.get(MAX_PAIRS) {
        return Err(Diagnostic::new(
            Code::InvalidPair,
            pair.span,
            format!("a script can have at most {MAX_PAIRS} pairs"),
        ));
    }
    for (index, pair) in script.pairs.iter().enumerate() {
        let invalid = |message: String| Diagnostic::new(Code::InvalidPair, pair.span, message);
        if script.pairs[..index].iter().any(|p| p.name == pair.name) {
            return Err(invalid(format!(
                "there is already a pair called `{}`",
                pair.name
            )));
        }
        match (&pair.keys, &pair.start.keys, &pair.end.keys) {
            (Some(_), None, None) | (None, Some(_), Some(_)) => {}
            (None, None, None) => {
                return Err(invalid(format!(
                    "pair `{}` needs a key to match its probes by",
                    pair.name
                ))
                .with_note(format!("such as `pair {}[tid] = ...`", pair.name)));
            }
            (Some(_), _, _) => {
                return Err(invalid(
                    "a pair's key goes either after its name or after each probe, not both"
                        .to_string(),
                ));
            }
            _ => {
                return Err(invalid(
                    "when the probes have their own keys, both need one".to_string(),
                ));
            }
        }
        if pair.captures.len() > MAX_CAPTURES {
            return Err(invalid(format!(
                "a pair can keep at most {MAX_CAPTURES} values"
            )));
        }
        for (i, (name, _)) in pair.captures.iter().enumerate() {
            if name == "ns" || pair.captures[..i].iter().any(|(n, _)| n == name) {
                return Err(invalid(format!(
                    "pair `{}` can't keep two values called `{name}`",
                    pair.name
                ))
                .with_note("`ns` is the time between the probes"));
            }
        }
    }
    let pair_of = |block: &ast::ProbeBlock| {
        let parts = &block.probes[0].parts;
        script.pairs.iter().position(|p| p.name == parts[0])
    };
    let mut handlers: Vec<Vec<ast::ProbeBlock>> = vec![Vec::new(); script.pairs.len()];
    // Each block, with where it goes: its own place, or a pair's.
    let mut placed: Vec<(u32, ast::ProbeBlock)> = Vec::new();
    for block in &script.probes {
        let Some(pair) = pair_of(block) else {
            let probe = &block.probes[0];
            if let [name, end] = probe.parts.as_slice()
                && end == "end"
                && !PROBE_KINDS.contains(&name.as_str())
                && !later_probes.contains(&name.as_str())
            {
                let mut error = Diagnostic::new(
                    Code::UnknownName,
                    probe.span,
                    format!("there is no pair called `{name}`"),
                );
                let names: Vec<String> = script
                    .pairs
                    .iter()
                    .map(|p| format!("`{}`", p.name))
                    .collect();
                error = error.with_note(if names.is_empty() {
                    format!("declare it first, as in `pair {name}[tid] = START -> END`")
                } else {
                    format!("the pairs are {}", names.join(", "))
                });
                return Err(error);
            }
            placed.push((block.span.start, block.clone()));
            continue;
        };
        let probe = &block.probes[0];
        if probe.parts.len() != 2 || probe.parts[1] != "end" {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!(
                    "`{}` is a pair, so its probe is `{}:end`",
                    probe.parts[0], probe.parts[0]
                ),
            ));
        }
        if let Some(other) = block.probes.get(1) {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                other.span,
                format!(
                    "`{}` must be the only probe in its block",
                    probe.parts.join(":")
                ),
            ));
        }
        handlers[pair].push(block.clone());
    }
    for (index, (pair, handlers)) in script.pairs.iter().zip(handlers).enumerate() {
        let make = |side: &ast::PairSide, kind: StmtKind| ast::ProbeBlock {
            probes: vec![side.probe.clone()],
            predicate: side.predicate.clone(),
            body: ast::Block {
                stmts: vec![ast::Stmt {
                    kind,
                    span: pair.span,
                }],
                span: pair.span,
            },
            span: pair.span,
        };
        placed.push((
            pair.span.start,
            make(&pair.start, StmtKind::PairStart { pair: index }),
        ));
        let at = handlers.last().map_or(pair.span.start, |h| h.span.start);
        placed.push((
            at,
            make(
                &pair.end,
                StmtKind::PairEnd {
                    pair: index,
                    handlers,
                },
            ),
        ));
    }
    // Stable, so a pair's start comes before its end.
    placed.sort_by_key(|(at, _)| *at);
    Ok(placed.into_iter().map(|(_, block)| block).collect())
}

// Unifies a pair's key types: integers as map keys do, and strings to the
// longer one, since each side's string is zero-padded to it.
fn unify_pair_key(a: &[Type], b: &[Type]) -> Option<Vec<Type>> {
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

// Replaces `probe` in a block with the name of its probe. A kernel block
// with several probes that uses `probe` becomes one block per probe.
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
    // Each probe's function, for `func`.
    let function = |point: &AttachPoint| match point {
        AttachPoint::Function { function, .. } => Some(function.clone()),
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
        if name.len() >= PROBE_LEN {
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
        // As written: `BEGIN`, `END` or `interval:s:1`.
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

/// Calls `f` on every expression in `stmts` and `predicate`, outer ones
/// first.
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
        span: Span::new(0, 0),
    };
    for_each_expr(&mut block, &mut |e| f(e));
}

/// Calls `f` on every expression in `stmts`, outer ones first, to change
/// them: the runtime uses it to put the time into userspace blocks.
pub fn map_exprs(stmts: &mut [TypedStmt], f: &mut dyn FnMut(&mut TypedExpr)) {
    let mut block = TypedBlock {
        kind: BlockKind::Probe,
        attach: Vec::new(),
        predicate: None,
        stmts: stmts.to_vec(),
        vars: Vec::new(),
        span: Span::new(0, 0),
    };
    for_each_expr(&mut block, f);
    stmts.clone_from_slice(&block.stmts);
}

// Calls `f` on every expression in a block, outer ones first.
fn for_each_expr(block: &mut TypedBlock, f: &mut dyn FnMut(&mut TypedExpr)) {
    fn walk(expr: &mut TypedExpr, f: &mut dyn FnMut(&mut TypedExpr)) {
        f(expr);
        match &mut expr.kind {
            TypedExprKind::ReadStr { ptr, .. } | TypedExprKind::Load { ptr, .. } => walk(ptr, f),
            TypedExprKind::MapRead { keys, .. } => keys.iter_mut().for_each(|k| walk(k, f)),
            TypedExprKind::Unary { operand, .. } => walk(operand, f),
            TypedExprKind::Binary { lhs, rhs, .. } => {
                walk(lhs, f);
                walk(rhs, f);
            }
            TypedExprKind::Int(_)
            | TypedExprKind::Context
            | TypedExprKind::Str(_)
            | TypedExprKind::Builtin(_)
            | TypedExprKind::Arg { .. }
            | TypedExprKind::CharArrayArg { .. }
            | TypedExprKind::Var(_) => {}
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
            TypedStmt::Let { value, .. } => walk(value, f),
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
                        span: handler.span,
                    };
                    for_each_expr(&mut inner, f);
                    handler.predicate = inner.predicate;
                    handler.stmts = inner.stmts;
                }
            }
            TypedStmt::Exit { .. }
            | TypedStmt::Print { .. }
            | TypedStmt::PrintOpen { .. }
            | TypedStmt::Clear { .. } => {}
        }
    }
}

struct Checker<'a> {
    source: &'a Source,
    target: &'a dyn Target,
    maps: Vec<MapInfo>,
    formats: Vec<FormatInfo>,
    warnings: Vec<Diagnostic>,
    // The kind of block being checked.
    context: BlockKind,
    // The probes of the block being checked, for `args`.
    probes: Vec<ProbeArgs>,
    // The scratch variables of the block being checked.
    vars: Vec<VarInfo>,
    // Whether the keys of a map read are being checked.
    reading_map: bool,
    // The script's arguments.
    params: &'a [String],
    // The script's pairs, with what checking has learned of them.
    pairs: Vec<PairState>,
    // The pair whose end handlers are being checked, if any.
    current_pair: Option<usize>,
}

struct PairState {
    decl: ast::Pair,
    // The key's types, once a side has been checked.
    key: Option<Vec<Type>>,
    // The kept values' types, once the start has been checked.
    captures: Vec<Type>,
    // The kernel type of each kept value that is a pointer with one, so
    // handlers can follow it, as in `read.file->f_pos`.
    capture_btf: Vec<Option<crate::btf::TypeId>>,
}

struct VarInfo {
    name: String,
    // The type it was last set to.
    ty: Type,
    // The bytes it needs for the largest value it is set to.
    size: u32,
    // Where it was first set, for error notes.
    span: Span,
}

// A probe's arguments and return value, or why we couldn't read them.
#[derive(Clone)]
struct ProbeArgs {
    // For messages: "tracepoint `sched:sched_switch`".
    what: String,
    // For notes that compare probes: "sched:sched_switch".
    label: String,
    // A syscall tracepoint or a uprobe, whose pointers point to user memory.
    user_memory: bool,
    fields: Result<Vec<Field>, String>,
    retval: Result<Field, String>,
}

// `BEGIN`, `END` or an `interval` probe alone makes a userspace block.
// Mixing them with other probes is an error the checker reports. An
// interval's period is filled in by `Checker::block`.
fn block_kind(block: &ast::ProbeBlock) -> BlockKind {
    match block.probes[0].parts.as_slice() {
        [name] if name == "BEGIN" => BlockKind::Begin,
        [name] if name == "END" => BlockKind::End,
        [name, ..] if name == "interval" => BlockKind::Interval {
            period: Duration::ZERO,
        },
        _ => BlockKind::Probe,
    }
}

// The period of `interval:s:N`, `interval:ms:N`, `interval:Ns` or
// `interval:Nms`.
fn interval_period(probe: &ast::Probe) -> Result<Duration, Diagnostic> {
    let invalid = |message: String| {
        Diagnostic::new(Code::InvalidProbe, probe.span, message)
            .with_note("an interval looks like interval:s:1 or interval:100ms")
    };
    let (unit, count) = match probe.parts.as_slice() {
        [_, unit, count] => (unit.as_str(), count.as_str()),
        [_, spec] => {
            let digits = spec
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(spec.len());
            (&spec[digits..], &spec[..digits])
        }
        _ => {
            return Err(invalid(format!(
                "`{}` isn't a valid interval",
                probe.parts.join(":")
            )));
        }
    };
    let count: u64 = count
        .parse()
        .map_err(|_| invalid(format!("`{count}` isn't a whole number")))?;
    let period = match unit {
        "s" => Duration::from_secs(count),
        "ms" => Duration::from_millis(count),
        _ => {
            return Err(invalid(format!(
                "unknown interval unit `{unit}`, expected `s` or `ms`"
            )));
        }
    };
    if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&period) {
        return Err(invalid(format!(
            "an interval must be between {}ms and {}h",
            MIN_INTERVAL.as_millis(),
            MAX_INTERVAL.as_secs() / 3600
        )));
    }
    Ok(period)
}

// The rate of `profile:hz:N`, `profile:s:N`, `profile:ms:N` or
// `profile:us:N`, also written `profile:99hz` or `profile:10ms`.
fn profile_rate(probe: &ast::Probe) -> Result<ProfileRate, Diagnostic> {
    let invalid = |message: String| {
        Diagnostic::new(Code::InvalidProbe, probe.span, message)
            .with_note("a profile probe looks like profile:hz:99 or profile:ms:10")
    };
    let (unit, count) = match probe.parts.as_slice() {
        [_, unit, count] => (unit.as_str(), count.as_str()),
        [_, spec] => {
            let digits = spec
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(spec.len());
            (&spec[digits..], &spec[..digits])
        }
        _ => {
            return Err(invalid(format!(
                "`{}` isn't a valid profile probe",
                probe.parts.join(":")
            )));
        }
    };
    let count: u64 = count
        .parse()
        .map_err(|_| invalid(format!("`{count}` isn't a whole number")))?;
    let nanos = match unit {
        "hz" => {
            if !(1..=MAX_PROFILE_HZ).contains(&count) {
                return Err(invalid(format!(
                    "a profile probe can fire 1 to {MAX_PROFILE_HZ} times a second on each CPU"
                )));
            }
            return Ok(ProfileRate::Hz(count));
        }
        "s" => count.checked_mul(1_000_000_000),
        "ms" => count.checked_mul(1_000_000),
        "us" => count.checked_mul(1000),
        _ => {
            return Err(invalid(format!(
                "unknown profile unit `{unit}`, expected `hz`, `s`, `ms` or `us`"
            )));
        }
    };
    let min = 1_000_000_000 / MAX_PROFILE_HZ;
    match nanos {
        Some(nanos) if (min..=3_600_000_000_000).contains(&nanos) => Ok(ProfileRate::Period(nanos)),
        _ => Err(invalid(format!(
            "a profile probe's period must be between {}ms and 1h",
            min / 1_000_000
        ))),
    }
}

impl Checker<'_> {
    // Checks a block. Probes that each get a program of their own, where
    // `args` can be in a different place for each, are checked one at a
    // time, giving a block each.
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
            if let Some(other) = attach.iter().find(|a| a.kind() != attach[0].kind()) {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    other.span(),
                    format!(
                        "a block's probes must all be of one kind, but this is a {} and `{}` is a {}",
                        other.kind(),
                        attach[0].name(),
                        attach[0].kind()
                    ),
                )
                .with_note("put each kind of probe in a block of its own"));
            }
            attach
        };
        if attach.len() < 2 || !attach[0].one_per_program() {
            return Ok(vec![self.body(block, kind, attach)?]);
        }
        let probes = std::mem::take(&mut self.probes);
        // Where the first probe's warnings end: the same warnings again for
        // each probe would only be noise.
        let mut warnings_end = None;
        let mut typed = Vec::new();
        for (point, probe) in attach.into_iter().zip(probes) {
            self.probes = vec![probe];
            self.vars.clear();
            typed.push(self.body(block, kind, vec![point])?);
            match warnings_end {
                None => warnings_end = Some(self.warnings.len()),
                Some(end) => self.warnings.truncate(end),
            }
        }
        Ok(typed)
    }

    // Checks a block's predicate and statements for the probes in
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
        let stmts: Vec<TypedStmt> = block
            .body
            .stmts
            .iter()
            .map(|stmt| self.stmt(stmt))
            .collect::<Result<_, _>>()?;
        if let Some(exit) = stmts
            .iter()
            .position(|s| matches!(s, TypedStmt::Exit { .. }))
            && exit + 1 < stmts.len()
        {
            let first = &block.body.stmts[exit + 1];
            let last = &block.body.stmts[stmts.len() - 1];
            self.warnings.push(Diagnostic::warning(
                Code::UnreachableCode,
                first.span.to(last.span),
                "this never runs, because `exit()` comes first",
            ));
        }
        Ok(TypedBlock {
            kind,
            attach,
            predicate,
            stmts,
            vars: self.vars.iter().map(|v| v.size).collect(),
            span: block.span,
        })
    }

    // Adds the tracepoints `probe` names to `attach`: one, or every match of
    // a wildcard. A tracepoint already there isn't added again, since it
    // would count every event twice.
    fn probe(
        &mut self,
        probe: &ast::Probe,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        // Probe text is limited to ASCII letters, digits and a few symbols by
        // the lexer, so it's safe to quote in messages.
        let spec = probe.parts.join(":");
        let kind = probe.parts[0].as_str();
        if kind == "BEGIN" || kind == "END" || kind == "interval" {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{kind}` must be the only probe in its block"),
            ));
        }
        if let Some(function_probe) = FunctionProbe::from_name(kind) {
            return self.kprobe(probe, function_probe, attach);
        }
        if kind == "profile" {
            let point = AttachPoint::Profile {
                rate: profile_rate(probe)?,
                span: probe.span,
            };
            if !attach.contains(&point) {
                let none = || {
                    Err(
                        "profile probes sample whatever is running, so they have no arguments"
                            .to_string(),
                    )
                };
                self.probes.push(ProbeArgs {
                    what: format!("`{}`", point.name()),
                    label: point.name(),
                    user_memory: false,
                    fields: none(),
                    retval: Err("profile probes have no `retval`".to_string()),
                });
                attach.push(point);
            }
            return Ok(());
        }
        if kind == "uprobe" || kind == "uretprobe" {
            return self.uprobe(probe, kind == "uretprobe", attach);
        }
        if kind == "usdt" {
            return self.usdt(probe, attach);
        }
        if kind != "tracepoint" {
            let (code, message) = if LATER_PROBES.contains(&kind) {
                (
                    Code::UnsupportedProbe,
                    format!("`{kind}` probes aren't supported yet"),
                )
            } else {
                (Code::InvalidProbe, format!("unknown probe type `{kind}`"))
            };
            return Err(Diagnostic::new(code, probe.span, message)
                .with_note(
                    "this version supports tracepoint, kprobe, kretprobe, fentry, fexit, uprobe, uretprobe, usdt, profile, interval, BEGIN and END probes",
                ));
        }

        let [_, category, name] = probe.parts.as_slice() else {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid tracepoint"),
            )
            .with_note("a tracepoint looks like tracepoint:CATEGORY:NAME"));
        };
        if category.contains(['*', '?']) || name.contains(['*', '?']) {
            let all = self.target.tracepoints().map_err(|reason| {
                Diagnostic::new(
                    Code::ProbeUnverified,
                    probe.span,
                    format!("can't list the tracepoints to match `{spec}`: {reason}"),
                )
            })?;
            let pattern = Pattern::new(&format!("{category}:{name}"));
            let matches: Vec<_> = all
                .into_iter()
                .filter(|(c, n)| pattern.matches(c, n))
                .collect();
            if matches.is_empty() {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!("no tracepoint on this host matches `{spec}`"),
                )
                .with_note("`creeprs probes` lists them"));
            }
            for (category, name) in matches {
                let lookup = self.target.tracepoint(&category, &name);
                self.tracepoint(&category, &name, lookup, probe.span, attach);
            }
            return Ok(());
        }
        for part in [category, name] {
            if !is_tracefs_name(part) {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    probe.span,
                    format!("`{spec}` isn't a valid tracepoint"),
                )
                .with_note("tracepoint names only use letters, digits and `_`"));
            }
        }

        let lookup = self.target.tracepoint(category, name);
        if lookup == Lookup::Missing {
            return Err(Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("tracepoint `{category}:{name}` doesn't exist on this host"),
            ));
        }
        self.tracepoint(category, name, lookup, probe.span, attach);
        Ok(())
    }

    // Adds one tracepoint, with what looking it up found, and its arguments
    // for `args`.
    fn tracepoint(
        &mut self,
        category: &str,
        name: &str,
        lookup: Lookup,
        span: Span,
        attach: &mut Vec<AttachPoint>,
    ) {
        let duplicate = attach.iter().any(|a| {
            matches!(a, AttachPoint::Tracepoint { category: c, name: n, .. }
                if (c.as_str(), n.as_str()) == (category, name))
        });
        if duplicate {
            return;
        }
        let fields = match lookup {
            Lookup::Found(format) => Ok(parse_format(&format, category)),
            // A wildcard only matches listed tracepoints, so this is a race
            // with the tracepoint going away.
            Lookup::Missing => Err("it doesn't exist".to_string()),
            Lookup::Unknown(reason) => {
                self.warnings.push(Diagnostic::warning(
                    Code::ProbeUnverified,
                    span,
                    format!("couldn't check that tracepoint `{category}:{name}` exists: {reason}"),
                ));
                Err(reason)
            }
        };
        self.probes.push(ProbeArgs {
            what: format!("tracepoint `{category}:{name}`"),
            label: format!("{category}:{name}"),
            user_memory: category == "syscalls",
            fields,
            retval: Err("tracepoints have no return value".to_string()),
        });
        attach.push(AttachPoint::Tracepoint {
            category: category.to_string(),
            name: name.to_string(),
            span,
        });
    }

    // Adds the kernel functions `probe` names: one, or every match of a
    // wildcard.
    fn kprobe(
        &mut self,
        probe: &ast::Probe,
        ret: FunctionProbe,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let spec = probe.parts.join(":");
        let kind = &probe.parts[0];
        let [_, function] = probe.parts.as_slice() else {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid {kind}"),
            )
            .with_note(format!("a {kind} looks like {kind}:FUNCTION")));
        };
        if function.contains(['*', '?']) {
            let all = self.target.kernel_functions().map_err(|reason| {
                Diagnostic::new(
                    Code::ProbeUnverified,
                    probe.span,
                    format!("can't list the kernel functions to match `{spec}`: {reason}"),
                )
            })?;
            let matches: Vec<String> = all
                .into_iter()
                .filter(|name| pattern::glob(function, name))
                .collect();
            if matches.is_empty() {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!("no kernel function on this host matches `{spec}`"),
                ));
            }
            for name in matches {
                self.kernel_function(&name, ret, probe.span, attach);
            }
            return Ok(());
        }
        if !function
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid {kind}"),
            )
            .with_note("function names only use letters, digits, `_` and `.`"));
        }
        if let Ok(btf) = self.target.btf()
            && btf.function(function).is_none()
        {
            return Err(Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("kernel function `{function}` doesn't exist on this host"),
            )
            .with_note(
                "its BTF lists every function that can be traced; `creeprs probes` searches them",
            ));
        }
        self.kernel_function(function, ret, probe.span, attach);
        Ok(())
    }

    // `uprobe:BINARY:SYMBOL` and `uretprobe:BINARY:SYMBOL`, where SYMBOL
    // may have wildcards. User programs have no BTF, so the arguments are
    // the registers that carry them, as 64-bit values.
    fn uprobe(
        &mut self,
        probe: &ast::Probe,
        ret: bool,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let spec = probe.parts.join(":");
        let kind = &probe.parts[0];
        let invalid = |note: &str| {
            Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid {kind}"),
            )
            .with_note(note.to_string())
        };
        let [_, binary, symbol] = probe.parts.as_slice() else {
            return Err(invalid(&format!(
                "a {kind} looks like {kind}:/bin/bash:readline or {kind}:libc:malloc"
            )));
        };
        if symbol.is_empty()
            || !symbol
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'*' | b'?'))
        {
            return Err(invalid(
                "symbol names only use letters, digits, `_`, `.` and `$`",
            ));
        }
        let (path, table) = self.target.user_functions(binary).map_err(|reason| {
            Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("can't use `{binary}` for {kind} `{spec}`: {reason}"),
            )
        })?;
        let Some(path) = path.to_str().map(str::to_string) else {
            return Err(invalid("the file's path must be UTF-8"));
        };
        let matches: Vec<&crate::symbols::Function> = if symbol.contains(['*', '?']) {
            table
                .functions()
                .iter()
                .filter(|f| pattern::glob(symbol, &f.name))
                .collect()
        } else {
            table.function(symbol).into_iter().collect()
        };
        if matches.is_empty() {
            return Err(Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("{path} has no function matching `{symbol}`"),
            )
            .with_note("its symbol table may have been stripped; `creeprs probes 'uprobe:PATH:*'` lists what it has"));
        }
        for function in matches {
            let Some(offset) = table.file_offset(function.address) else {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!(
                        "`{}` in {path} isn't in a part of the file that is loaded",
                        function.name
                    ),
                ));
            };
            let point = AttachPoint::User {
                binary: path.clone(),
                symbol: function.name.clone(),
                offset,
                ret,
                span: probe.span,
            };
            if attach.contains(&point) {
                continue;
            }
            let (fields, retval) = user_fields(ret);
            self.probes.push(ProbeArgs {
                what: format!("{kind} `{}`", function.name),
                label: point.name(),
                user_memory: true,
                fields,
                retval,
            });
            attach.push(point);
        }
        Ok(())
    }

    // `usdt:BINARY:PROVIDER:NAME`, or `usdt:BINARY:NAME` for any provider,
    // where the provider and name may have wildcards. Each site of a probe
    // is attached on its own, since its arguments have their own places.
    fn usdt(
        &mut self,
        probe: &ast::Probe,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let spec = probe.parts.join(":");
        let (binary, provider, name) = match probe.parts.as_slice() {
            [_, binary, provider, name] => (binary, provider.as_str(), name),
            [_, binary, name] => (binary, "*", name),
            _ => {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    probe.span,
                    format!("`{spec}` isn't a valid usdt probe"),
                )
                .with_note(
                    "a usdt probe looks like usdt:/usr/bin/python3:python:function__entry",
                ));
            }
        };
        let (path, table) = self.target.user_functions(binary).map_err(|reason| {
            Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("can't use `{binary}` for `{spec}`: {reason}"),
            )
        })?;
        let Some(path) = path.to_str().map(str::to_string) else {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                "the file's path must be UTF-8",
            ));
        };
        let matches: Vec<&crate::usdt::Probe> = table
            .usdt()
            .iter()
            .filter(|p| pattern::glob(provider, &p.provider) && pattern::glob(name, &p.name))
            .collect();
        if matches.is_empty() {
            return Err(Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("{path} has no USDT probe matching `{provider}:{name}`"),
            )
            .with_note(format!(
                "`creeprs probes 'usdt:{binary}'` lists the probes it has"
            )));
        }
        let wildcard = format!("{provider}:{name}").contains(['*', '?']);
        let mut guarded = 0;
        for site in matches {
            if site.semaphore != 0 {
                // Its code only runs while a counter in the process is
                // raised, which would mean changing the process.
                if !wildcard {
                    return Err(unsupported(
                        probe.span,
                        format!(
                            "`{}:{}` in {path} is guarded by a semaphore, which isn't supported yet",
                            site.provider, site.name
                        ),
                    ));
                }
                guarded += 1;
                continue;
            }
            let Some(offset) = table.file_offset(site.address) else {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!(
                        "`{}:{}` in {path} isn't in a part of the file that is loaded",
                        site.provider, site.name
                    ),
                ));
            };
            let point = AttachPoint::Usdt {
                binary: path.clone(),
                provider: site.provider.clone(),
                name: site.name.clone(),
                offset,
                span: probe.span,
            };
            if attach.contains(&point) {
                continue;
            }
            self.probes.push(ProbeArgs {
                what: format!("usdt `{}:{}`", site.provider, site.name),
                label: point.name(),
                user_memory: true,
                fields: Ok(site
                    .args
                    .iter()
                    .enumerate()
                    .map(|(i, arg)| usdt_field(i, arg))
                    .collect()),
                retval: Err("USDT probes have no `retval`".to_string()),
            });
            attach.push(point);
        }
        if guarded > 0 {
            self.warnings.push(Diagnostic::warning(
                Code::Unsupported,
                probe.span,
                format!("left out {guarded} USDT probes guarded by a semaphore, which isn't supported yet"),
            ));
        }
        if attach.is_empty() {
            return Err(unsupported(
                probe.span,
                format!("every USDT probe matching `{provider}:{name}` is guarded by a semaphore"),
            ));
        }
        Ok(())
    }

    // Adds one kernel function, with its arguments (at entry) or return
    // value (at return), from its BTF signature.
    fn kernel_function(
        &mut self,
        function: &str,
        kind: FunctionProbe,
        span: Span,
        attach: &mut Vec<AttachPoint>,
    ) {
        let duplicate = attach.iter().any(|a| {
            matches!(a, AttachPoint::Function { function: f, probe, .. } if f == function && *probe == kind)
        });
        if duplicate {
            return;
        }
        let point = AttachPoint::Function {
            function: function.to_string(),
            probe: kind,
            span,
        };
        let signature = match self.target.btf() {
            Ok(btf) => btf
                .function(function)
                .map(|sig| (btf, sig))
                .ok_or_else(|| format!("its BTF doesn't describe `{function}`")),
            Err(reason) => {
                self.warnings.push(Diagnostic::warning(
                    Code::ProbeUnverified,
                    span,
                    format!("couldn't check that kernel function `{function}` exists: {reason}"),
                ));
                Err(reason)
            }
        };
        let (fields, retval) = match &signature {
            Err(reason) => (Err(reason.clone()), Err(reason.clone())),
            Ok((btf, sig)) => function_fields(btf, function, sig, kind),
        };
        self.probes.push(ProbeArgs {
            what: point.name().replacen(':', " `", 1) + "`",
            label: point.name(),
            user_memory: false,
            fields,
            retval,
        });
        attach.push(point);
    }

    // `retval`: the same in every probe of the block.
    fn retval(&self, span: Span) -> Result<(TypedExprKind, Type), Diagnostic> {
        Ok(field_value(&self.retval_field(span)?))
    }

    // The field `retval` reads, the same in every probe of the block.
    fn retval_field(&self, span: Span) -> Result<Field, Diagnostic> {
        if self.context.in_userspace() {
            return Err(Diagnostic::new(
                Code::Unsupported,
                span,
                "`retval` describes the traced event, so BEGIN, END and interval blocks don't have it",
            ));
        }
        let mut found: Option<(&Field, &ProbeArgs)> = None;
        for probe in &self.probes {
            let field = probe.retval.as_ref().map_err(|reason| {
                Diagnostic::new(
                    Code::Unsupported,
                    span,
                    format!("{} has no `retval`: {reason}", probe.what),
                )
            })?;
            if let FieldKind::Unsupported(what) = field.kind {
                return Err(unsupported(
                    span,
                    format!(
                        "`retval` is `{}`, and {what} aren't supported yet",
                        field.c_type
                    ),
                ));
            }
            match found {
                Some((first, first_probe)) if first.kind != field.kind => {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        span,
                        "`retval` differs between the probes of this block",
                    )
                    .with_note(format!(
                        "it is `{}` in `{}`, but `{}` in `{}`",
                        first.c_type, first_probe.label, field.c_type, probe.label
                    )));
                }
                Some(_) => {}
                None => found = Some((field, probe)),
            }
        }
        let (field, _) = found.expect("a kernel block has at least one probe");
        Ok(field.clone())
    }

    fn btf(&self, span: Span) -> Result<&crate::btf::Btf, Diagnostic> {
        self.target.btf().map_err(|reason| {
            Diagnostic::new(
                Code::ProbeUnverified,
                span,
                format!("can't read the kernel's types: {reason}"),
            )
        })
    }

    // Where `expr` is, if it has a kernel type: `args.NAME` of a kernel
    // function, `retval`, or a member reached from one of them. `None` for
    // anything else, such as a tracepoint's argument.
    fn kernel_place(&mut self, expr: &ast::Expr) -> Result<Option<KernelPlace>, Diagnostic> {
        match &expr.kind {
            ExprKind::Field {
                base,
                field,
                arrow: false,
            } if matches!(&base.kind, ExprKind::Ident(b) if b == "args") => {
                let (found, _) = self.arg(base, field, expr.span)?;
                Ok(found
                    .btf_type
                    .map(|ty| KernelPlace::value(&found, ty, expr.span)))
            }
            ExprKind::Cast {
                to: ast::CastType::Struct(name),
                operand,
            } => {
                let pointer = self.int_expr(operand, "what is cast")?;
                if self.probes.iter().any(|p| p.user_memory) {
                    return Err(unsupported(
                        expr.span,
                        "this probe's pointers are to user memory, which has no kernel types",
                    )
                    .with_note("a cast reads kernel memory through BTF"));
                }
                let btf = self.btf(expr.span)?;
                let Some(ty) = btf.pointer_to_struct(name) else {
                    return Err(Diagnostic::new(
                        Code::UnknownName,
                        expr.span,
                        format!("the kernel's types have no `struct {name} *`"),
                    ));
                };
                Ok(Some(KernelPlace {
                    place: Location::Value(pointer),
                    ty,
                }))
            }
            ExprKind::Ident(name) if name == "curtask" || name == "ppid" => {
                if self.context.in_userspace() {
                    return Err(Diagnostic::new(
                        Code::Unsupported,
                        expr.span,
                        format!(
                            "`{name}` describes the traced event, so BEGIN, END and interval blocks don't have it"
                        ),
                    ));
                }
                let btf = self.btf(expr.span)?;
                let Some(ty) = btf.pointer_to_struct("task_struct") else {
                    return Err(Diagnostic::new(
                        Code::ProbeUnverified,
                        expr.span,
                        "the kernel's types have no `struct task_struct *`",
                    ));
                };
                let task = KernelPlace {
                    place: Location::Value(TypedExpr {
                        kind: TypedExprKind::Builtin(Builtin::CurTask),
                        ty: Type::U64,
                        span: expr.span,
                    }),
                    ty,
                };
                if name == "curtask" {
                    return Ok(Some(task));
                }
                // ppid is curtask->real_parent->tgid.
                let parent = self.member(task, "real_parent", true, expr.span)?;
                self.member(parent, "tgid", true, expr.span).map(Some)
            }
            ExprKind::Ident(name) if name == "retval" && !self.context.in_userspace() => {
                let found = self.retval_field(expr.span)?;
                Ok(found
                    .btf_type
                    .map(|ty| KernelPlace::value(&found, ty, expr.span)))
            }
            ExprKind::Field {
                base,
                field,
                arrow: false,
            } if self.kept_pointer(base, field, expr.span).is_some() => {
                Ok(self.kept_pointer(base, field, expr.span))
            }
            ExprKind::Field { base, field, arrow } => match self.kernel_place(base)? {
                Some(place) => self.member(place, field, *arrow, expr.span).map(Some),
                None => Ok(None),
            },
            _ => Ok(None),
        }
    }

    // The member `name` of the struct or union at `place`, or of the one it
    // points to.
    fn member(
        &self,
        place: KernelPlace,
        name: &str,
        arrow: bool,
        span: Span,
    ) -> Result<KernelPlace, Diagnostic> {
        use crate::btf::Kind;
        let btf = self.btf(span)?;
        let ty = btf.resolve(place.ty);
        let (ptr, offset, composite) = match btf.kind(ty) {
            Kind::Ptr { to } => (place.load(8, span), 0, *to),
            Kind::Struct(_) | Kind::Union(_) if arrow => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "`->` needs a pointer, but this is `{}`; use `.`",
                        btf.describe(place.ty)
                    ),
                ));
            }
            Kind::Struct(_) | Kind::Union(_) => match place.place {
                Location::Memory { ptr, offset } => (ptr, offset, ty),
                Location::Value(_) => unreachable!("structs passed by value are refused"),
            },
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!("this is `{}`, which has no members", btf.describe(place.ty)),
                ));
            }
        };
        let outer = btf.resolve(composite);
        match btf.kind(outer) {
            Kind::Struct(_) | Kind::Union(_) => {}
            Kind::Fwd { .. } => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "`{}` isn't defined in this kernel's BTF, so its members are unknown",
                        btf.describe(outer)
                    ),
                ));
            }
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "this points to `{}`, which has no members",
                        btf.describe(composite)
                    ),
                ));
            }
        }
        let Some(found) = btf.member(outer, name) else {
            let mut names: Vec<&str> = match btf.kind(outer) {
                Kind::Struct(c) | Kind::Union(c) => btf
                    .members(c)
                    .iter()
                    .map(|m| btf.name(m.name))
                    .filter(|n| !n.is_empty())
                    .collect(),
                _ => Vec::new(),
            };
            let more = names.len() > 12;
            names.truncate(12);
            return Err(Diagnostic::new(
                Code::UnknownName,
                span,
                format!("`{}` has no member `{name}`", btf.describe(outer)),
            )
            .with_note(format!(
                "its members are {}{}",
                names.join(", "),
                if more { ", ..." } else { "" }
            )));
        };
        if found.bitfield_size != 0 || found.bit_offset % 8 != 0 {
            return Err(unsupported(
                span,
                format!("`{name}` is a bitfield, and bitfields aren't supported yet"),
            ));
        }
        Ok(KernelPlace {
            place: Location::Memory {
                ptr,
                offset: offset + found.bit_offset / 8,
            },
            ty: found.ty,
        })
    }

    // Reads the value at `place`: an integer, a pointer (as an address) or
    // a `char` array (as a string).
    fn finish_place(
        &self,
        place: KernelPlace,
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        use crate::btf::Kind;
        let btf = self.btf(span)?;
        let ty = btf.resolve(place.ty);
        let (size, signed) = match btf.kind(ty) {
            Kind::Int { size, signed, .. } | Kind::Enum { size, signed, .. }
                if matches!(size, 1 | 2 | 4 | 8) =>
            {
                (*size, *signed)
            }
            Kind::Ptr { .. } => (8, false),
            Kind::Array { elem, len }
                if matches!(btf.kind(btf.resolve(*elem)), Kind::Int { size: 1, .. }) =>
            {
                let Location::Memory { ptr, offset } = place.place else {
                    unreachable!("arrays aren't passed in registers")
                };
                let len = (*len as usize).clamp(1, MAX_STR_LEN);
                let ptr = offset_by(ptr, offset);
                return Ok((
                    TypedExprKind::ReadStr {
                        ptr: Box::new(ptr),
                        user: false,
                    },
                    Type::Str { len },
                ));
            }
            Kind::Struct(c) | Kind::Union(c) => {
                let first = btf
                    .members(c)
                    .iter()
                    .map(|m| btf.name(m.name))
                    .find(|n| !n.is_empty())
                    .unwrap_or("member");
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "this is `{}`; pick a member, as in `.{first}`",
                        btf.describe(place.ty)
                    ),
                ));
            }
            _ => {
                return Err(unsupported(
                    span,
                    format!(
                        "values of type `{}` aren't supported yet",
                        btf.describe(place.ty)
                    ),
                ));
            }
        };
        let typed = place.load(size, span);
        Ok((typed.kind, Type::Int { signed }))
    }

    fn stmt(&mut self, stmt: &ast::Stmt) -> Result<TypedStmt, Diagnostic> {
        let (target, op, value) = match &stmt.kind {
            StmtKind::PairStart { pair } => return self.pair_start(*pair, stmt.span),
            StmtKind::PairEnd { pair, handlers } => {
                return self.pair_end(*pair, handlers, stmt.span);
            }
            StmtKind::Assign { target, op, value } => (target, op, value),
            StmtKind::Expr(expr) => {
                if let ExprKind::Call { name, args } = &expr.kind {
                    match name.as_str() {
                        "printf" => return self.printf(args, stmt.span),
                        "print" | "clear" => return self.map_action(name, args, stmt.span),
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
            // Anything else is a value to keep, as in `@start[tid] = nsecs`.
            _ => return self.assign_map(name, keys, *span, value, stmt.span),
        };
        let wants_value = function != "count";
        match (wants_value, args.as_slice()) {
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
            "hist" => MapValue::Hist { signed },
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

    // A pair's key at one of its probes, checked against the other side's.
    fn pair_key(&mut self, pair: usize, start: bool) -> Result<Vec<TypedExpr>, Diagnostic> {
        let decl = &self.pairs[pair].decl;
        let side = if start { &decl.start } else { &decl.end };
        let exprs = side
            .keys
            .clone()
            .or_else(|| decl.keys.clone())
            .expect("pair_blocks checks keys");
        let (name, span) = (decl.name.clone(), decl.span);
        let keys = exprs
            .iter()
            .map(|e| {
                let typed = self.expr(e)?;
                self.refuse_stack(&typed)?;
                Ok(typed)
            })
            .collect::<Result<Vec<_>, Diagnostic>>()?;
        let types: Vec<Type> = keys.iter().map(|k| k.ty).collect();
        let unified = match &self.pairs[pair].key {
            None => Some(types.clone()),
            Some(existing) => unify_pair_key(existing, &types),
        };
        let Some(unified) = unified else {
            return Err(Diagnostic::new(
                Code::MapKeyMismatch,
                span,
                format!(
                    "pair `{name}`'s key is {} at one probe but {} at the other",
                    describe_key(self.pairs[pair].key.as_deref().unwrap_or_default()),
                    describe_key(&types)
                ),
            ));
        };
        self.pairs[pair].key = Some(unified);
        Ok(keys)
    }

    fn pair_start(&mut self, pair: usize, span: Span) -> Result<TypedStmt, Diagnostic> {
        let keys = self.pair_key(pair, true)?;
        let decl = self.pairs[pair].decl.clone();
        let mut captures = Vec::new();
        let mut capture_btf = Vec::new();
        for (name, expr) in &decl.captures {
            capture_btf.push(self.pointer_type(expr)?);
            let value = self.expr(expr)?;
            if matches!(value.ty, Type::Stack { .. }) {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    expr.span,
                    format!("`{name}` can't keep a stack; pairs keep integers and strings"),
                ));
            }
            captures.push(value);
        }
        self.pairs[pair].captures = captures.iter().map(|c| c.ty).collect();
        self.pairs[pair].capture_btf = capture_btf;
        Ok(TypedStmt::PairStart {
            pair,
            keys,
            captures,
            span,
        })
    }

    fn pair_end(
        &mut self,
        pair: usize,
        handlers: &[ast::ProbeBlock],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let keys = self.pair_key(pair, false)?;
        let decl = self.pairs[pair].decl.clone();
        // The duration and kept values are variables the handlers read as
        // `NAME.ns` and `NAME.field`; `$` names can't hold a `.`.
        let mut vars = Vec::new();
        let types = std::iter::once(Type::U64).chain(self.pairs[pair].captures.clone());
        let names = std::iter::once("ns").chain(decl.captures.iter().map(|(n, _)| n.as_str()));
        for (name, ty) in names.zip(types) {
            let size = match ty {
                Type::Str { len } => (len as u32).next_multiple_of(8),
                _ => 8,
            };
            self.vars.push(VarInfo {
                name: format!("{}.{name}", decl.name),
                ty,
                size,
                span,
            });
            vars.push(self.vars.len() - 1);
        }
        self.current_pair = Some(pair);
        let mut typed = Vec::new();
        // An earlier handler that always calls `exit()` ends the program.
        let mut exited = false;
        for handler in handlers {
            if exited {
                self.warnings.push(Diagnostic::warning(
                    Code::UnreachableCode,
                    handler.span,
                    format!(
                        "this never runs, because an earlier `{}:end` block always calls `exit()`",
                        decl.name
                    ),
                ));
            }
            let first_var = self.vars.len();
            let predicate = match &handler.predicate {
                Some(expr) => Some(self.int_expr(expr, "a predicate")?),
                None => None,
            };
            let stmts = handler
                .body
                .stmts
                .iter()
                .map(|stmt| self.stmt(stmt))
                .collect::<Result<Vec<_>, _>>()?;
            // Each handler's variables are its own, as each block's are.
            for var in &mut self.vars[first_var..] {
                var.name.insert(0, '\0');
            }
            exited |=
                predicate.is_none() && stmts.iter().any(|s| matches!(s, TypedStmt::Exit { .. }));
            typed.push(Handler {
                predicate,
                stmts,
                span: handler.span,
            });
        }
        self.current_pair = None;
        Ok(TypedStmt::PairEnd {
            pair,
            keys,
            vars,
            handlers: typed,
            span,
        })
    }

    // The kernel type of `expr` if it is a pointer with one.
    fn pointer_type(&mut self, expr: &ast::Expr) -> Result<Option<crate::btf::TypeId>, Diagnostic> {
        let Some(place) = self.kernel_place(expr)? else {
            return Ok(None);
        };
        let btf = self.btf(expr.span)?;
        let is_pointer = matches!(
            btf.kind(btf.resolve(place.ty)),
            crate::btf::Kind::Ptr { .. }
        );
        Ok(is_pointer.then_some(place.ty))
    }

    // A kept pointer read in its pair's handler, as a place to follow:
    // the `read.file` of `read.file->f_pos`.
    fn kept_pointer(&self, base: &ast::Expr, field: &str, span: Span) -> Option<KernelPlace> {
        let ExprKind::Ident(name) = &base.kind else {
            return None;
        };
        let pair = self.current_pair?;
        let state = &self.pairs[pair];
        if &state.decl.name != name {
            return None;
        }
        let index = state.decl.captures.iter().position(|(n, _)| n == field)?;
        let ty = state.capture_btf.get(index).copied().flatten()?;
        let full = format!("{name}.{field}");
        let var = self.vars.iter().position(|v| v.name == full)?;
        Some(KernelPlace {
            place: Location::Value(TypedExpr {
                kind: TypedExprKind::Var(var),
                ty: Type::U64,
                span,
            }),
            ty,
        })
    }

    // `NAME.ns` or `NAME.field` in a `NAME:end` handler, if `base` names a
    // pair.
    fn pair_field(
        &self,
        base: &ast::Expr,
        field: &str,
        span: Span,
    ) -> Option<Result<(TypedExprKind, Type), Diagnostic>> {
        let ExprKind::Ident(name) = &base.kind else {
            return None;
        };
        let pair = self.pairs.iter().position(|p| &p.decl.name == name)?;
        if self.current_pair != Some(pair) {
            return Some(Err(Diagnostic::new(
                Code::Unsupported,
                span,
                format!("`{name}.{field}` can only be read in `{name}:end` blocks"),
            )));
        }
        let full = format!("{name}.{field}");
        Some(match self.vars.iter().position(|v| v.name == full) {
            Some(id) => Ok((TypedExprKind::Var(id), self.vars[id].ty)),
            None => {
                let mut fields = vec!["ns".to_string()];
                fields.extend(
                    self.pairs[pair]
                        .decl
                        .captures
                        .iter()
                        .map(|(n, _)| n.clone()),
                );
                Err(Diagnostic::new(
                    Code::UnknownName,
                    span,
                    format!("pair `{name}` has no `{field}`"),
                )
                .with_note(format!("it has {}", fields.join(", "))))
            }
        })
    }

    // `@map[keys] = value`: keeps an integer for the key, which probes can
    // read back.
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
        // The map exists before its value is checked, so the value can read
        // it, as in `@calls[tid] = @calls[tid] + 1`.
        if !self.maps.iter().any(|m| &m.name == name) {
            self.map(
                name,
                &keys,
                MapValue::Value { signed: false },
                place_span,
                value.span,
            )?;
        }
        let typed = self.expr(value)?;
        if !typed.ty.is_int() {
            return Err(unsupported(
                value.span,
                format!(
                    "maps can only hold integers so far, but this is {}",
                    typed.ty.describe()
                ),
            ));
        }
        let map_value = MapValue::Value {
            signed: typed.ty.is_signed(),
        };
        let map = self.map(name, &keys, map_value, place_span, value.span)?;
        Ok(TypedStmt::Update {
            map,
            keys,
            value: Some(typed),
            span,
        })
    }

    // `@map[keys]` in an expression: the value last assigned for the key, or
    // 0 if there is none.
    fn read_map(
        &mut self,
        name: &Option<String>,
        keys: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        if self.context.in_userspace() {
            return Err(unsupported(
                span,
                "reading a map in BEGIN, END and interval blocks isn't supported yet; `print()` shows it",
            ));
        }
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
        if !matches!(value, MapValue::Value { .. }) {
            return Err(unsupported(
                span,
                format!(
                    "`{}` holds {} values, which each CPU keeps apart, so a probe can't read them yet",
                    map_name(name),
                    aggregate_name(value)
                ),
            )
            .with_note("a map that is assigned to, as in `@start[tid] = nsecs`, can be read"));
        }
        if self.reading_map {
            return Err(unsupported(
                span,
                "a map's key can't read another map yet; use a scratch variable",
            ));
        }
        self.reading_map = true;
        let keys = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>();
        self.reading_map = false;
        let keys = keys?;
        let map = self.map(name, &keys, value, span, span)?;
        Ok((
            TypedExprKind::MapRead { map, keys },
            Type::Int {
                signed: value.is_signed(),
            },
        ))
    }

    // `printf("format", args...)`: the format must be a string literal, and
    // each argument must suit its conversion.
    fn printf(&mut self, args: &[ast::Expr], span: Span) -> Result<TypedStmt, Diagnostic> {
        let Some((first, rest)) = args.split_first() else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`printf()` needs a format string",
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
                format!("`printf()` takes at most {MAX_PRINTF_ARGS} arguments after the format"),
            ));
        }
        let mut typed = Vec::new();
        for (arg, conversion) in rest.iter().zip(conversions) {
            let arg = self.expr(arg)?;
            self.refuse_stack(&arg)?;
            if conversion.kind.takes_string() != matches!(arg.ty, Type::Str { .. }) {
                let wanted = if conversion.kind.takes_string() {
                    "a string"
                } else {
                    "an integer"
                };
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
        self.formats.push(FormatInfo {
            text: text.clone(),
            args: typed.iter().map(|a| a.ty).collect(),
        });
        Ok(TypedStmt::Printf {
            format: self.formats.len() - 1,
            args: typed,
            span,
        })
    }

    // `print(@map)` or `clear(@map)`. The map must be one the script counts
    // into somewhere.
    fn map_action(
        &mut self,
        action: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                format!("`{action}()` takes one map, as in `{action}(@name)`"),
            ));
        };
        if let ExprKind::Call { name, args } = &arg.kind
            && name == "open"
            && action == "print"
        {
            return self.print_open(args, span);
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
        if !self.context.in_userspace() {
            return Err(unsupported(
                span,
                format!("`{action}()` can only be used in BEGIN, END and interval blocks so far"),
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
        Ok(if action == "print" {
            TypedStmt::Print { map, span }
        } else {
            TypedStmt::Clear { map, span }
        })
    }

    // `print(open(NAME))`: the starts of a pair with no end yet.
    fn print_open(&mut self, args: &[ast::Expr], span: Span) -> Result<TypedStmt, Diagnostic> {
        let [
            ast::Expr {
                kind: ExprKind::Ident(name),
                span: name_span,
            },
        ] = args
        else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`open()` takes a pair's name, as in `open(read)`",
            ));
        };
        let Some(pair) = self.pairs.iter().position(|p| &p.decl.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                *name_span,
                format!("there is no pair called `{name}`"),
            ));
        };
        if !self.context.in_userspace() {
            return Err(unsupported(
                span,
                "`print()` can only be used in BEGIN, END and interval blocks so far",
            ));
        }
        Ok(TypedStmt::PrintOpen { pair, span })
    }

    // `delete(@map[keys])`.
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
        let Some(existing) = self.maps.iter().find(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                arg.span,
                format!("unknown map `{}`", map_name(name)),
            )
            .with_note(
                "a map exists once a probe above assigns to it, as in `@name[key] = count()`",
            ));
        };
        let value = existing.value;
        if existing.key.is_empty() && keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                format!(
                    "`{}` has no key, so it has no entry to delete",
                    map_name(name)
                ),
            )
            .with_note("`clear()` in an END block empties a whole map"));
        }
        if let MapValue::Hist { .. } = value {
            return Err(unsupported(
                arg.span,
                "deleting from a histogram isn't supported yet",
            ));
        }
        let keys = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        // Check the key against the map's, as an update would.
        let map = self.map(name, &keys, value, arg.span, arg.span)?;
        Ok(TypedStmt::Delete { map, keys, span })
    }

    // Finds `args.name` in every probe of the block. They must all have it,
    // at the same place and of the same kind. Also returns whether the
    // probes' pointers are user pointers: true if every probe is a syscall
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
            let btf = self.target.btf().ok();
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

    // `str(args.ptr)` or `str(args.ptr, len)`. The pointer must come straight
    // from a tracepoint argument, so we know whether it points to user or
    // kernel memory: syscall arguments point to user memory, and other
    // tracepoints' pointers to kernel memory.
    fn read_str(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        // str($1) is the argument as a string.
        if let [arg] = args
            && let ExprKind::Var(name) = &arg.kind
            && is_param(name)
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
        // A value with a kernel type, such as a kernel function's argument
        // or a member reached from one, is in kernel memory.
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
                        "`str()` needs a pointer, but this is `{}`",
                        btf.describe(place.ty)
                    ),
                ));
            }
            let ptr = place.load(8, ptr.span);
            return Ok((
                TypedExprKind::ReadStr {
                    ptr: Box::new(ptr),
                    user: false,
                },
                Type::Str { len },
            ));
        }
        let (found, user, field) = match &ptr.kind {
            ExprKind::Field { base, field, .. } => {
                let (found, user) = self.arg(base, field, ptr.span)?;
                (found, user, format!("args.{field}"))
            }
            ExprKind::Ident(name) if name == "retval" => {
                let found = self.retval_field(ptr.span)?;
                let user = self.probes.iter().all(|p| p.user_memory).then_some(true);
                // A uretprobe's retval is an integer to scripts, but may
                // be a pointer.
                let found = Field {
                    kind: FieldKind::Pointer,
                    ..found
                };
                (found, user, "retval".to_string())
            }
            _ => {
                return Err(unsupported(
                    ptr.span,
                    "`str()` only reads pointer arguments such as `args.filename` so far",
                ));
            }
        };
        if found.kind != FieldKind::Pointer {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                ptr.span,
                format!(
                    "`str()` needs a pointer, but `{field}` is `{}`",
                    found.c_type
                ),
            ));
        }
        let Some(user) = user else {
            return Err(Diagnostic::new(
                Code::Unsupported,
                ptr.span,
                "`str()` can't tell user pointers from kernel ones when a block mixes syscall and other tracepoints",
            )
            .with_note("split the probes into separate blocks"));
        };
        let ptr = TypedExpr {
            kind: field_value(&found).0,
            ty: Type::U64,
            span: ptr.span,
        };
        Ok((
            TypedExprKind::ReadStr {
                ptr: Box::new(ptr),
                user,
            },
            Type::Str { len },
        ))
    }

    // Finds the map called `name`, or adds it. A map's key types are fixed by
    // its first use, and every later use must match, except that an integer
    // part becomes signed if any use of it is signed.
    fn map(
        &mut self,
        name: &Option<String>,
        keys: &[TypedExpr],
        value: MapValue,
        span: Span,
        value_span: Span,
    ) -> Result<MapId, Diagnostic> {
        let key: Vec<Type> = keys.iter().map(|k| k.ty).collect();
        if let Some(index) = self.maps.iter().position(|m| &m.name == name) {
            let existing = &self.maps[index];
            let unified: Option<Vec<Type>> = (existing.key.len() == key.len())
                .then(|| {
                    existing
                        .key
                        .iter()
                        .zip(&key)
                        .map(|(a, b)| a.unify(*b))
                        .collect()
                })
                .flatten();
            let Some(unified) = unified else {
                let (line, _) = self.source.line_col(existing.span.start);
                return Err(Diagnostic::new(
                    Code::MapKeyMismatch,
                    span,
                    format!(
                        "`{}` is used with a different key than before",
                        existing.display_name()
                    ),
                )
                .with_note(format!(
                    "here the key is {}, but on line {line} it is {}",
                    describe_key(&key),
                    describe_key(&existing.key),
                )));
            };
            let Some(unified_value) = existing.value.unify(value) else {
                let (line, _) = self.source.line_col(existing.span.start);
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
                .with_note(format!("its values were set by line {line}")));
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
        });
        Ok(MapId(self.maps.len() - 1))
    }

    // `$name = value`, or `$name += value` and the like, which mean
    // `$name = $name + value`.
    // The script argument `$N`, which must have been given.
    fn param(&self, name: &str, span: Span) -> Result<&str, Diagnostic> {
        let index: usize = name.parse().unwrap_or(0);
        match index.checked_sub(1).and_then(|i| self.params.get(i)) {
            Some(param) => Ok(param),
            None => Err(Diagnostic::new(
                Code::MissingArgument,
                span,
                format!(
                    "the script uses `${name}`, but {} given",
                    match self.params.len() {
                        0 => "no arguments were".to_string(),
                        1 => "only 1 argument was".to_string(),
                        n => format!("only {n} arguments were"),
                    }
                ),
            )
            .with_note("arguments follow the script's file, or all come after -e SCRIPT")),
        }
    }

    // `$N` as an integer, or `$#`, the number of arguments.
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

    fn set_var(
        &mut self,
        name: &str,
        span: Span,
        op: AssignOp,
        value: &ast::Expr,
        stmt_span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        if is_param(name) {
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
        self.refuse_stack(&value)?;
        let size = match value.ty {
            Type::Int { .. } | Type::Stack { .. } => 8,
            Type::Str { len } => (len as u32).next_multiple_of(8),
        };
        let var = match self.vars.iter().position(|v| v.name == name) {
            Some(id) => {
                let existing = &mut self.vars[id];
                if existing.ty.is_int() != value.ty.is_int() {
                    let (line, _) = self.source.line_col(existing.span.start);
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        value.span,
                        format!(
                            "`${name}` holds {}, so it can't be set to {}",
                            existing.ty.describe(),
                            value.ty.describe()
                        ),
                    )
                    .with_note(format!("it was first set on line {line}")));
                }
                existing.ty = value.ty;
                existing.size = existing.size.max(size);
                id
            }
            None => {
                self.vars.push(VarInfo {
                    name: name.to_string(),
                    ty: value.ty,
                    size,
                    span,
                });
                self.vars.len() - 1
            }
        };
        let total: u32 = self.vars.iter().map(|v| v.size).sum();
        if total > MAX_VAR_BYTES {
            return Err(Diagnostic::new(
                Code::TooManyVariables,
                span,
                format!(
                    "this block's scratch variables take {total} bytes, over the limit of {MAX_VAR_BYTES}"
                ),
            )
            .with_note("integers take 8 bytes, and strings their length"));
        }
        Ok(TypedStmt::Let {
            var,
            value,
            span: stmt_span,
        })
    }

    fn int_expr(&mut self, expr: &ast::Expr, what: &str) -> Result<TypedExpr, Diagnostic> {
        let typed = self.expr(expr)?;
        self.require_int(typed, what)
    }

    // Stacks can only be map keys, since only userspace can name their
    // frames.
    fn refuse_stack(&self, typed: &TypedExpr) -> Result<(), Diagnostic> {
        match typed.ty {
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

    fn expr(&mut self, expr: &ast::Expr) -> Result<TypedExpr, Diagnostic> {
        let (kind, ty) = match &expr.kind {
            // Literals are signed, unless they only fit unsigned.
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
            } if self.pair_field(base, field, expr.span).is_some() => self
                .pair_field(base, field, expr.span)
                .expect("checked above")?,
            ExprKind::Field { .. } if self.kernel_place(expr)?.is_some() => {
                let place = self.kernel_place(expr)?.expect("checked above");
                self.finish_place(place, expr.span)?
            }
            ExprKind::Field { base, field, arrow } => {
                if !matches!(&base.kind, ExprKind::Ident(b) if b == "args") {
                    let what = self
                        .source
                        .text()
                        .get(base.span.start as usize..base.span.end as usize)
                        .unwrap_or("this")
                        .to_string();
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
                let (field, _) = self.arg(base, field, expr.span)?;
                field_value(&field)
            }
            ExprKind::Call { name, args } if name == "str" => self.read_str(args, expr.span)?,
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
            ExprKind::Ident(name) if name == "curtask" || name == "ppid" => {
                let place = self
                    .kernel_place(expr)?
                    .expect("curtask and ppid are kernel places");
                self.finish_place(place, expr.span)?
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
                    .with_note("the builtins are pid, tid, ppid, uid, gid, comm, cpu, cgroup, nsecs, elapsed, probe, func, retval, curtask, kstack and ustack"));
                };
                // The runtime gives userspace blocks the time when they run.
                let timeless =
                    matches!(builtin, Builtin::Probe | Builtin::Nsecs | Builtin::Elapsed);
                if self.context.in_userspace() && !timeless {
                    return Err(Diagnostic::new(
                        Code::Unsupported,
                        expr.span,
                        format!(
                            "`{name}` describes the traced event, so BEGIN, END and interval blocks don't have it"
                        ),
                    ));
                }
                (TypedExprKind::Builtin(builtin), ty)
            }
            ExprKind::Unary { op, operand } => {
                let operand = self.int_expr(operand, "the operand")?;
                // Negating makes a value signed, so `-pid` is negative. `!`
                // gives 0 or 1, and `~` keeps the operand's signedness.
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
                ));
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
            ExprKind::Var(name) if is_param(name) => {
                let value = self.param_int(name, expr.span)?;
                return self
                    .expr(&ast::Expr {
                        kind: ExprKind::Int(value as u64),
                        span: expr.span,
                    })
                    .map(|mut typed| {
                        // Negative arguments stay signed; others are like literals.
                        typed.ty = Type::I64;
                        typed
                    });
            }
            ExprKind::Var(name) => match self.vars.iter().position(|v| v.name == *name) {
                Some(id) => (TypedExprKind::Var(id), self.vars[id].ty),
                None => {
                    return Err(Diagnostic::new(
                        Code::UnsetVariable,
                        expr.span,
                        format!("`${name}` is used before it is set"),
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

/// Evaluates an integer expression in userspace, with the same results as
/// the code `codegen` generates for it: 64-bit wrapping arithmetic, division
/// by zero giving 0, `%` by zero giving the dividend, and shift counts taken
/// modulo 64.
///
/// It is for `BEGIN` and `END` blocks, where the type checker rules out
/// builtins, so it panics on one. `vars` holds the values of scratch
/// variables, by id. Strings are compared with [`evaluate_str`].
pub fn evaluate(expr: &TypedExpr, vars: &[Value]) -> u64 {
    match &expr.kind {
        TypedExprKind::Int(value) => *value,
        TypedExprKind::Var(var) => match &vars[*var] {
            Value::Int(n) => *n as u64,
            Value::Uint(n) => *n,
            Value::Str(_) => panic!("variable {var} holds a string"),
            Value::Stack { .. } => panic!("variable {var} holds a stack"),
        },
        TypedExprKind::Str(_) => panic!("a string isn't an integer"),
        TypedExprKind::Builtin(_)
        | TypedExprKind::MapRead { .. }
        | TypedExprKind::Arg { .. }
        | TypedExprKind::Load { .. }
        | TypedExprKind::Context
        | TypedExprKind::CharArrayArg { .. }
        | TypedExprKind::ReadStr { .. } => {
            panic!(
                "{:?} describes an event, so it can't be evaluated in userspace",
                expr.kind
            )
        }
        TypedExprKind::Unary { op, operand } => {
            let value = evaluate(operand, vars);
            match op {
                UnaryOp::Neg => value.wrapping_neg(),
                UnaryOp::BitNot => !value,
                UnaryOp::Not => u64::from(value == 0),
            }
        }
        TypedExprKind::Binary { op, lhs, rhs } => {
            // `&&` and `||` skip the right side when the left decides.
            match op {
                BinaryOp::And => {
                    return u64::from(evaluate(lhs, vars) != 0 && evaluate(rhs, vars) != 0);
                }
                BinaryOp::Or => {
                    return u64::from(evaluate(lhs, vars) != 0 || evaluate(rhs, vars) != 0);
                }
                BinaryOp::Eq | BinaryOp::Ne if !lhs.ty.is_int() => {
                    let equal = evaluate_str(lhs, vars) == evaluate_str(rhs, vars);
                    return u64::from(equal == (*op == BinaryOp::Eq));
                }
                _ => {}
            }
            let (a, b) = (evaluate(lhs, vars), evaluate(rhs, vars));
            let signed = operation_is_signed(*op, lhs.ty, rhs.ty);
            let (sa, sb) = (a as i64, b as i64);
            let compare = |unsigned: bool, signed_result: bool| {
                u64::from(if signed { signed_result } else { unsigned })
            };
            match op {
                BinaryOp::Add => a.wrapping_add(b),
                BinaryOp::Sub => a.wrapping_sub(b),
                BinaryOp::Mul => a.wrapping_mul(b),
                BinaryOp::Div if b == 0 => 0,
                BinaryOp::Div if signed => sa.wrapping_div(sb) as u64,
                BinaryOp::Div => a / b,
                BinaryOp::Mod if b == 0 => a,
                BinaryOp::Mod if signed => sa.wrapping_rem(sb) as u64,
                BinaryOp::Mod => a % b,
                BinaryOp::Shl => a.wrapping_shl(b as u32),
                BinaryOp::Shr if signed => sa.wrapping_shr(b as u32) as u64,
                BinaryOp::Shr => a.wrapping_shr(b as u32),
                BinaryOp::BitAnd => a & b,
                BinaryOp::BitOr => a | b,
                BinaryOp::BitXor => a ^ b,
                BinaryOp::Eq => u64::from(a == b),
                BinaryOp::Ne => u64::from(a != b),
                BinaryOp::Lt => compare(a < b, sa < sb),
                BinaryOp::Le => compare(a <= b, sa <= sb),
                BinaryOp::Gt => compare(a > b, sa > sb),
                BinaryOp::Ge => compare(a >= b, sa >= sb),
                BinaryOp::And | BinaryOp::Or => unreachable!("handled above"),
            }
        }
    }
}

/// Evaluates a string expression in userspace: a literal, or a variable
/// holding one.
pub fn evaluate_str<'a>(expr: &'a TypedExpr, vars: &'a [Value]) -> &'a [u8] {
    match &expr.kind {
        TypedExprKind::Str(bytes) => bytes,
        TypedExprKind::Var(var) => match &vars[*var] {
            Value::Str(bytes) => bytes,
            other => panic!("variable {var} holds {other:?}, not a string"),
        },
        other => panic!("{other:?} can't be evaluated as a string in userspace"),
    }
}

/// Whether a binary operation on integers is signed: the operation compares,
/// divides or shifts as signed if this is true for its operands.
pub fn operation_is_signed(op: BinaryOp, lhs: Type, rhs: Type) -> bool {
    match op {
        // A shift's signedness comes from the value being shifted.
        BinaryOp::Shl | BinaryOp::Shr => lhs.is_signed(),
        _ => lhs.is_signed() || rhs.is_signed(),
    }
}

// The type of a binary operation's result. Comparisons and `&&`/`||` give 0
// or 1, typed as signed like any small literal. Everything else takes the
// operation's signedness.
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

// The functions whose results only a map can hold.
const AGGREGATES: [&str; 6] = ["count", "sum", "min", "max", "avg", "hist"];

fn aggregate_outside_assignment(name: &str, span: Span) -> Diagnostic {
    let example = if name == "count" { "" } else { "x" };
    Diagnostic::new(
        Code::Unsupported,
        span,
        format!("`{name}()` can only be assigned to a map, as in `@[comm] = {name}({example})`"),
    )
}

// The function's name alone, such as `sum()`, for messages.
fn aggregate_name(value: MapValue) -> &'static str {
    match value {
        MapValue::Count => "`count()`",
        MapValue::Sum { .. } => "`sum()`",
        MapValue::Min { .. } => "`min()`",
        MapValue::Max { .. } => "`max()`",
        MapValue::Avg { .. } => "`avg()`",
        MapValue::Hist { .. } => "`hist()`",
        MapValue::Value { .. } => "assigned",
    }
}

fn map_name(name: &Option<String>) -> String {
    format!("@{}", name.as_deref().unwrap_or(""))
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
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::syntax::parser::parse;

    // A target with a fixed set of tracepoints, which records each lookup.
    struct FakeTarget {
        tracepoints: Vec<(&'static str, &'static str)>,
        unknown: bool,
        lookups: RefCell<Vec<String>>,
        btf: crate::btf::Btf,
    }

    // A few kernel functions, with types as Linux has them, shortened.
    fn fake_btf() -> crate::btf::Btf {
        let mut b = crate::btf::builder::Builder::new();
        let int = b.int("int", 4, true);
        let long = b.int("long", 8, true);
        let ulong = b.int("long unsigned int", 8, false);
        let char = b.int("char", 1, true);
        let bool = b.int("_Bool", 1, false);
        let size_t = b.typedef("size_t", ulong);
        let ssize_t = b.typedef("ssize_t", long);
        let loff_t = b.typedef("loff_t", long);
        let u32_ = b.int("unsigned int", 4, false);
        let u16_ = b.int("unsigned short", 2, false);
        let u64_ = b.int("long long unsigned int", 8, false);
        let uchar = b.int("unsigned char", 1, false);
        let uchar_ptr = b.ptr(uchar);
        let cchar_ptr = b.ptr(uchar_ptr);
        let _ = cchar_ptr;
        // struct qstr { union { struct { u32 hash; u32 len; }; u64 hash_len; };
        //               const unsigned char *name; }
        let hash_len = b.composite("", 8, false, &[("hash", u32_, 0, 0), ("len", u32_, 32, 0)]);
        let anon = b.composite(
            "",
            8,
            true,
            &[("", hash_len, 0, 0), ("hash_len", u64_, 0, 0)],
        );
        let qstr = b.composite(
            "qstr",
            16,
            false,
            &[("", anon, 0, 0), ("name", uchar_ptr, 64, 0)],
        );
        let iname = b.array(uchar, 32);
        let dentry = b.composite(
            "dentry",
            96,
            false,
            &[
                ("d_flags", u32_, 0, 0),
                ("d_name", qstr, 256, 0),
                ("d_iname", iname, 448, 0),
            ],
        );
        let dentry_ptr = b.ptr(dentry);
        let vfsmount = b.fwd("vfsmount");
        let vfsmount_ptr = b.ptr(vfsmount);
        let path = b.composite(
            "path",
            16,
            false,
            &[("mnt", vfsmount_ptr, 0, 0), ("dentry", dentry_ptr, 64, 0)],
        );
        let inode = b.composite(
            "inode",
            72,
            false,
            &[("i_mode", u16_, 0, 0), ("i_ino", ulong, 512, 0)],
        );
        let inode_ptr = b.ptr(inode);
        let ops = b.fwd("file_operations");
        let ops_ptr = b.ptr(ops);
        let file = b.composite(
            "file",
            48,
            false,
            &[
                ("f_flags", int, 0, 0),
                ("f_path", path, 64, 0),
                ("f_inode", inode_ptr, 192, 0),
                ("f_op", ops_ptr, 256, 0),
                ("f_mode", u32_, 320, 3),
            ],
        );
        let file_ptr = b.ptr(file);
        b.function("get_file", &[("fd", int)], file_ptr);
        let char_ptr = b.ptr(char);
        let loff_ptr = b.ptr(loff_t);
        let rw = [
            ("file", file_ptr),
            ("buf", char_ptr),
            ("count", size_t),
            ("pos", loff_ptr),
        ];
        b.function("vfs_read", &rw, ssize_t);
        b.function("vfs_write", &rw, ssize_t);
        b.function("do_exit", &[("code", long)], 0);
        let many: Vec<(&str, u32)> = ["a", "b", "c", "d", "e", "f", "g", "h", "i"]
            .iter()
            .map(|n| (*n, int))
            .collect();
        b.function("many_args", &many, int);
        let ts = b.composite(
            "timespec64",
            16,
            false,
            &[("tv_sec", long, 0, 0), ("tv_nsec", long, 64, 0)],
        );
        b.function("by_value", &[("ts", ts)], bool);
        b.function("unnamed", &[("", int)], int);
        // task_struct points to itself, so its pointer comes first.
        let pid_t = b.typedef("pid_t", int);
        let task_ptr = b.next_id() + 1;
        let task_ptr = b.ptr(task_ptr);
        b.composite(
            "task_struct",
            32,
            false,
            &[
                ("pid", pid_t, 0, 0),
                ("tgid", pid_t, 32, 0),
                ("real_parent", task_ptr, 64, 0),
            ],
        );
        crate::btf::Btf::parse(&b.build()).unwrap()
    }

    impl FakeTarget {
        fn new() -> FakeTarget {
            FakeTarget {
                tracepoints: vec![
                    ("raw_syscalls", "sys_enter"),
                    ("sched", "sched_switch"),
                    ("syscalls", "sys_enter_openat"),
                    ("sched", "sched_process_exec"),
                    ("sched", "sched_wakeup"),
                ],
                unknown: false,
                lookups: RefCell::new(Vec::new()),
                btf: fake_btf(),
            }
        }
    }

    // Format files as Linux 6.12 has them, shortened.
    fn fake_format(name: &str) -> &'static str {
        match name {
            "sys_enter" => {
                "\tfield:long id;\toffset:8;\tsize:8;\tsigned:1;
\tfield:unsigned long args[6];\toffset:16;\tsize:48;\tsigned:0;"
            }
            "sched_switch" => {
                "\tfield:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t prev_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:char next_comm[16];\toffset:40;\tsize:16;\tsigned:0;
\tfield:pid_t next_pid;\toffset:56;\tsize:4;\tsigned:1;"
            }
            "sys_enter_openat" => {
                "\tfield:int dfd;\toffset:16;\tsize:8;\tsigned:0;
\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;"
            }
            "sched_process_exec" => {
                "\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;"
            }
            "sched_wakeup" => {
                "\tfield:char comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t pid;\toffset:24;\tsize:4;\tsigned:1;"
            }
            _ => "",
        }
    }

    impl Target for FakeTarget {
        fn tracepoint(&self, category: &str, name: &str) -> Lookup {
            self.lookups.borrow_mut().push(format!("{category}:{name}"));
            if self.unknown {
                Lookup::Unknown("permission denied".to_string())
            } else if self.tracepoints.contains(&(category, name)) {
                Lookup::Found(fake_format(name).to_string())
            } else {
                Lookup::Missing
            }
        }

        fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
            if self.unknown {
                return Err("permission denied".to_string());
            }
            let mut list: Vec<_> = self
                .tracepoints
                .iter()
                .map(|(c, n)| (c.to_string(), n.to_string()))
                .collect();
            list.sort();
            Ok(list)
        }

        fn btf(&self) -> Result<&crate::btf::Btf, String> {
            if self.unknown {
                return Err("permission denied".to_string());
            }
            Ok(&self.btf)
        }

        fn user_functions(
            &self,
            name: &str,
        ) -> Result<(std::path::PathBuf, crate::symbols::SymbolTable), String> {
            match name {
                "/bin/fake" | "fake" => Ok((
                    "/bin/fake".into(),
                    crate::symbols::SymbolTable::fake(&[
                        ("main", 0x401000),
                        ("readline", 0x402000),
                        ("read_history", 0x403000),
                        ("elsewhere", 0x900000),
                    ]),
                )),
                _ => Err(format!("can't open {name}: No such file or directory")),
            }
        }
    }

    fn check_with(text: &str, target: &FakeTarget) -> Result<Checked, Diagnostic> {
        let source = Source::new("-e", text).unwrap();
        let script = parse(&source).unwrap_or_else(|d| panic!("{}", d.render(&source)));
        check(&source, &script, target)
    }

    fn check_ok(text: &str) -> TypedScript {
        let source = Source::new("-e", text).unwrap();
        match check_with(text, &FakeTarget::new()) {
            Ok(checked) => {
                assert!(checked.warnings.is_empty(), "{:?}", checked.warnings);
                checked.script
            }
            Err(d) => panic!("{}", d.render(&source)),
        }
    }

    fn check_err(text: &str) -> Diagnostic {
        check_with(text, &FakeTarget::new()).expect_err("checking should have failed")
    }

    const SYS_ENTER: &str = "tracepoint:raw_syscalls:sys_enter";

    // The first key of the first update in the first block.
    fn first_key(script: &TypedScript) -> &TypedExpr {
        match &script.blocks[0].stmts[0] {
            TypedStmt::Update { keys, value, .. } => keys.first().or(value.as_ref()).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn types_kernel_function_arguments() {
        let script = check_ok("kprobe:vfs_read { @[args.count] = count(); }");
        assert_eq!(
            script.blocks[0].attach,
            [AttachPoint::Function {
                function: "vfs_read".to_string(),
                probe: FunctionProbe::Kprobe,
                span: Span::new(0, 15)
            }]
        );
        let key = first_key(&script);
        assert_eq!(
            key.kind,
            TypedExprKind::Arg {
                offset: crate::arch::arg_offset(2).unwrap(),
                size: 8
            }
        );
        assert_eq!(key.ty, Type::U64);
        // Pointers are addresses; `str()` reads kernel memory.
        let script = check_ok("kprobe:vfs_read { @[args.file, str(args.buf)] = count(); }");
        let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
            panic!()
        };
        assert_eq!(keys[0].ty, Type::U64);
        assert!(matches!(
            keys[1].kind,
            TypedExprKind::ReadStr { user: false, .. }
        ));
        // Unnamed parameters are numbered.
        check_ok("kprobe:unnamed { @[args.arg0] = count(); }");
    }

    #[test]
    fn types_return_values() {
        let script = check_ok("kretprobe:vfs_read { @ = sum(retval); }");
        assert_eq!(script.blocks[0].attach[0].name(), "kretprobe:vfs_read");
        let value = first_key(&script);
        assert_eq!(
            value.kind,
            TypedExprKind::Arg {
                offset: crate::arch::RETVAL_OFFSET,
                size: 8
            }
        );
        assert_eq!(value.ty, Type::I64);
        let bool = check_ok("kretprobe:by_value { @[retval] = count(); }");
        assert_eq!(
            first_key(&bool).kind,
            TypedExprKind::Arg {
                offset: crate::arch::RETVAL_OFFSET,
                size: 1
            }
        );
    }

    #[test]
    fn explains_what_kernel_probes_cant_see() {
        for (text, code, message) in [
            (
                "kretprobe:vfs_read { @[args.count] = count(); }",
                Code::ProbeUnverified,
                "can't read the arguments of kretprobe `vfs_read`: a kretprobe can't see the arguments",
            ),
            (
                "kprobe:vfs_read { @[retval] = count(); }",
                Code::Unsupported,
                "kprobe `vfs_read` has no `retval`: only kretprobe, fexit and uretprobe blocks have `retval`",
            ),
            (
                "kretprobe:do_exit { @[retval] = count(); }",
                Code::Unsupported,
                "kretprobe `do_exit` has no `retval`: `do_exit` returns nothing",
            ),
            (
                "kprobe:vfs_read { @[args.nope] = count(); }",
                Code::UnknownName,
                "kprobe `vfs_read` has no argument `nope`",
            ),
            (
                "kprobe:many_args { @[args.i] = count(); }",
                Code::Unsupported,
                "`args.i` is `int`, and arguments passed on the stack aren't supported yet",
            ),
            (
                "kprobe:by_value { @[args.ts] = count(); }",
                Code::Unsupported,
                "`args.ts` is `struct timespec64`, and structs passed by value aren't supported yet",
            ),
            (
                "kprobe:nope { }",
                Code::ProbeNotFound,
                "kernel function `nope` doesn't exist on this host",
            ),
            (
                "kprobe:nope* { }",
                Code::ProbeNotFound,
                "no kernel function on this host matches `kprobe:nope*`",
            ),
            (
                "kprobe:vfs_read, tracepoint:sched:sched_switch { }",
                Code::InvalidProbe,
                "a block's probes must all be of one kind, but this is a tracepoint and `kprobe:vfs_read` is a kprobe",
            ),
            (
                "kprobe:vfs_read, kretprobe:vfs_read { }",
                Code::InvalidProbe,
                "a block's probes must all be of one kind",
            ),
            (
                "kprobe:a:b { }",
                Code::InvalidProbe,
                "`kprobe:a:b` isn't a valid kprobe",
            ),
            (
                "BEGIN { printf(\"%d\\n\", retval); }",
                Code::Unsupported,
                "`retval` describes the traced event",
            ),
        ] {
            let err = check_err(text);
            assert_eq!(err.code, code, "{text}: {}", err.message);
            assert!(err.message.starts_with(message), "{text}: {}", err.message);
        }
    }

    // A load of `size` bytes at `ptr + offset`.
    fn load(ptr: TypedExprKind, offset: u32, size: u32) -> TypedExprKind {
        TypedExprKind::Load {
            ptr: Box::new(TypedExpr {
                kind: ptr,
                ty: Type::U64,
                span: Span::new(0, 0),
            }),
            offset,
            size,
            user: false,
        }
    }

    // Compares expressions without their spans.
    fn shape(kind: &TypedExprKind) -> String {
        let text = format!("{kind:?}");
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some(at) = rest.find("span: Span") {
            out.push_str(&rest[..at]);
            rest = &rest[at..];
            rest = &rest[rest.find('}').unwrap() + 1..];
        }
        out + rest
    }

    #[test]
    fn reads_members_of_kernel_structs() {
        let file = TypedExprKind::Arg {
            offset: crate::arch::arg_offset(0).unwrap(),
            size: 8,
        };
        let key = |text: &str| {
            let script = check_ok(&format!("kprobe:vfs_read {{ @[{text}] = count(); }}"));
            let key = first_key(&script);
            (shape(&key.kind), key.ty)
        };
        // Through two pointers: the inode, then its number.
        let ino = (shape(&load(load(file.clone(), 24, 8), 64, 8)), Type::U64);
        assert_eq!(key("args.file->f_inode->i_ino"), ino);
        // `.` follows pointers too.
        assert_eq!(key("args.file.f_inode.i_ino"), ino);
        // An embedded struct adds its offset: f_path at 8, dentry at 8 in it;
        // then d_name at 32, and len at 4 inside its anonymous union.
        let dentry = load(file.clone(), 16, 8);
        assert_eq!(
            key("args.file->f_path.dentry->d_name.len"),
            (shape(&load(dentry.clone(), 36, 4)), Type::U64)
        );
        assert_eq!(key("args.file->f_inode->i_mode").1, Type::U64);
        assert_eq!(key("args.file->f_flags").1, Type::I64);
        // A char array is a string, read from the kernel.
        let script =
            check_ok("kprobe:vfs_read { @[args.file->f_path.dentry->d_iname] = count(); }");
        let iname = first_key(&script);
        assert_eq!(iname.ty, Type::Str { len: 32 });
        let TypedExprKind::ReadStr { ptr, user: false } = &iname.kind else {
            panic!("{iname:?}")
        };
        assert!(matches!(
            &ptr.kind,
            TypedExprKind::Binary {
                op: BinaryOp::Add,
                ..
            }
        ));
        // str() of a pointer member.
        let script = check_ok(
            "kprobe:vfs_read { @[str(args.file->f_path.dentry->d_name.name)] = count(); }",
        );
        let name = first_key(&script);
        assert_eq!(
            name.ty,
            Type::Str {
                len: DEFAULT_STR_LEN
            }
        );
        let TypedExprKind::ReadStr { ptr, user: false } = &name.kind else {
            panic!("{name:?}")
        };
        assert_eq!(shape(&ptr.kind), shape(&load(dentry, 40, 8)));
        // And of the return value.
        check_ok(
            "kretprobe:get_file { @[retval->f_flags, str(retval->f_path.dentry->d_name.name)] = count(); }",
        );
    }

    #[test]
    fn types_trampoline_arguments_and_return_values() {
        let context = TypedExprKind::Context;
        let key = |text: &str| {
            let script = check_ok(text);
            let key = first_key(&script);
            (shape(&key.kind), key.ty)
        };
        // vfs_read(struct file *file, char *buf, size_t count, loff_t *pos):
        // each argument has a slot, and the return value follows them.
        assert_eq!(
            key("fentry:vfs_read { @[args.count] = count(); }"),
            (shape(&load(context.clone(), 16, 8)), Type::U64)
        );
        assert_eq!(
            key("fexit:vfs_read { @[retval] = count(); }"),
            (shape(&load(context.clone(), 32, 8)), Type::I64)
        );
        assert_eq!(
            key("fexit:vfs_read { @[args.file->f_inode->i_ino] = count(); }"),
            (
                shape(&load(load(load(context, 0, 8), 24, 8), 64, 8)),
                Type::U64
            )
        );
        let err = check_err("fentry:vfs_read { @[retval] = count(); }");
        assert!(
            err.message
                .contains("only kretprobe, fexit and uretprobe blocks"),
            "{}",
            err.message
        );
        let err = check_err("kretprobe:vfs_read { @[args.count] = count(); }");
        assert!(err.message.contains("fexit can"), "{}", err.message);
    }

    #[test]
    fn checks_each_trampoline_against_its_own_function() {
        // retval is ssize_t in one and a pointer in the other.
        let text = "fexit:vfs_read, fexit:get_file { @[retval] = count(); exit(); @x = count(); }";
        let source = Source::new("-e", text).unwrap();
        let script = parse(&source).unwrap();
        let checked = check(&source, &script, &FakeTarget::new()).unwrap();
        assert_eq!(checked.script.blocks.len(), 2);
        assert_eq!(checked.script.maps[0].key, [Type::I64]);
        // The unreachable statement is reported once, not once per probe.
        assert_eq!(checked.warnings.len(), 1, "{:?}", checked.warnings);
    }

    #[test]
    fn gives_each_trampoline_its_own_program() {
        let script = check_ok("fentry:vfs_* { @[comm] = count(); }");
        assert!(script.blocks.len() > 1);
        assert!(script.blocks.iter().all(|b| b.attach.len() == 1));
        let script = check_ok("kprobe:vfs_* { @[comm] = count(); }");
        assert_eq!(script.blocks.len(), 1);
    }

    #[test]
    fn types_user_function_arguments() {
        let script = check_ok("uprobe:fake:readline { @[args.arg1, str(args.arg0)] = count(); }");
        assert_eq!(
            script.blocks[0].attach,
            [AttachPoint::User {
                binary: "/bin/fake".to_string(),
                symbol: "readline".to_string(),
                offset: 0x2000,
                ret: false,
                span: Span::new(0, 20),
            }]
        );
        let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
            panic!()
        };
        assert_eq!(
            keys[0].kind,
            TypedExprKind::Arg {
                offset: crate::arch::arg_offset(1).unwrap(),
                size: 8
            }
        );
        assert_eq!(keys[0].ty, Type::U64);
        assert!(matches!(
            keys[1].kind,
            TypedExprKind::ReadStr { user: true, .. }
        ));
        // A wildcard matches each function.
        let script = check_ok("uretprobe:/bin/fake:read* { @[probe, retval] = count(); }");
        let names: Vec<String> = script.blocks.iter().map(|b| b.attach[0].name()).collect();
        assert_eq!(
            names,
            [
                "uretprobe:/bin/fake:readline",
                "uretprobe:/bin/fake:read_history"
            ]
        );
        let script = check_ok("uretprobe:fake:readline { @[str(retval)] = count(); }");
        assert!(matches!(
            first_key(&script).kind,
            TypedExprKind::ReadStr { user: true, .. }
        ));
    }

    #[test]
    fn warns_about_busy_probes() {
        let warned = |text: &str| {
            let script = check_ok(text);
            busy_probe_warnings(&script)
                .into_iter()
                .map(|w| w.message)
                .collect::<Vec<_>>()
        };
        let found = warned("tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("`tracepoint:raw_syscalls:sys_enter` can fire"),
            "{found:?}"
        );
        assert!(warned("tracepoint:raw_syscalls:sys_enter /pid == 1/ { @ = count(); }").is_empty());
        assert!(warned("kprobe:vfs_read { @ = count(); }").is_empty());
        // A pair's start is checked; its end can't have a predicate.
        assert_eq!(
            warned(
                "pair x[tid] = tracepoint:raw_syscalls:sys_enter -> tracepoint:sched:sched_switch"
            )
            .len(),
            1
        );
        assert!(warned("pair x[tid] = tracepoint:raw_syscalls:sys_enter /pid == 1/ -> tracepoint:sched:sched_switch").is_empty());
    }

    #[test]
    fn checks_pair_probes() {
        let err =
            check_err("pair x[tid] = kprobe:vfs_read -> kprobe:vfs_read x:end { @ = count(); }");
        assert_eq!(err.code, Code::InvalidPair);
        assert!(
            err.message.contains("starts and ends at `kprobe:vfs_read`"),
            "{}",
            err.message
        );
        // Overlapping wildcards are caught after expansion.
        let err = check_err("pair x[tid] = kprobe:vfs_* -> kprobe:vfs_write");
        assert!(
            err.message.contains("`kprobe:vfs_write`"),
            "{}",
            err.message
        );

        let warnings = |text: &str| check_with(text, &FakeTarget::new()).unwrap().warnings;
        let found =
            warnings("pair x[tid] = kprobe:vfs_* -> kretprobe:vfs_* x:end { @ = count(); }");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].code, Code::AmbiguousPair);
        // Naming the function in the key matches each with its own return.
        check_ok(
            "pair x[tid, func] = kprobe:vfs_* -> kretprobe:vfs_* x:end { @[probe] = hist(x.ns); }",
        );

        let found = warnings(
            "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read
             x:end /pid == 1/ { exit(); } x:end { exit(); } x:end { @ = count(); }",
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].code, Code::UnreachableCode);
        assert!(
            found[0].message.contains("earlier `x:end`"),
            "{}",
            found[0].message
        );

        let err =
            check_err("pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read y:end { @ = count(); }");
        assert_eq!(err.code, Code::UnknownName);
        assert_eq!(err.message, "there is no pair called `y`");
        assert_eq!(err.notes, ["the pairs are `x`"]);
        // `kprobe:end` is still a kprobe.
        assert_ne!(
            check_err("kprobe:end { @ = count(); }").code,
            Code::UnknownName
        );
    }

    #[test]
    fn keeps_strings_in_pairs() {
        let script = check_ok(
            "pair x[tid] = kprobe:vfs_read with { name = comm } -> kretprobe:vfs_read
             x:end { @[x.name] = count(); }",
        );
        assert_eq!(script.pairs[0].capture_types, [Type::Str { len: 16 }]);
        assert_eq!(script.maps[0].key, [Type::Str { len: 16 }]);
        let err =
            check_err("pair x[tid] = kprobe:vfs_read with { s = kstack } -> kretprobe:vfs_read");
        assert!(
            err.message.contains("can't keep a stack"),
            "{}",
            err.message
        );
    }

    #[test]
    fn follows_kept_pointers() {
        let script = check_ok(
            "pair x[tid] = kprobe:vfs_read with { f = args.file, n = args.count } -> kretprobe:vfs_read
             x:end { @[str(x.f->f_path.dentry->d_name.name)] = sum(x.n); }",
        );
        assert_eq!(script.maps[0].key, [Type::Str { len: 64 }]);
        let err = check_err(
            "pair x[tid] = kprobe:vfs_read with { n = args.count } -> kretprobe:vfs_read
             x:end { @ = sum(x.n->f_pos); }",
        );
        assert!(
            err.message.starts_with("`x.n` has no kernel type"),
            "{}",
            err.message
        );
    }

    #[test]
    fn checks_pairs() {
        let script = check_ok(
            "pair read[tid] = kprobe:vfs_read with { bytes = args.count } -> kretprobe:vfs_read
             tracepoint:raw_syscalls:sys_enter { @x = 1; }
             read:end /read.ns > 1000/ { $us = read.ns / 1000; @us[comm] = hist($us); }
             read:end { $us = read.bytes; @bytes = sum($us); }",
        );
        assert_eq!(
            script.pairs,
            [PairInfo {
                name: "read".to_string(),
                key: vec![Type::U64],
                captures: vec!["bytes".to_string()],
                capture_types: vec![Type::U64],
                nested: false,
                handlers: 2,
                start: vec!["kprobe:vfs_read".to_string()],
                end: vec!["kretprobe:vfs_read".to_string()],
                span: script.pairs[0].span,
            }]
        );
        // The start where the pair is declared, the end where its last
        // handler is.
        let kinds: Vec<&str> = script.blocks.iter().map(|b| b.attach[0].kind()).collect();
        assert_eq!(kinds, ["kprobe", "tracepoint", "kretprobe"]);
        let TypedStmt::PairEnd { vars, handlers, .. } = &script.blocks[2].stmts[0] else {
            panic!("{:?}", script.blocks[2].stmts)
        };
        assert_eq!(handlers.len(), 2);
        // ns, bytes, then each handler's own $us.
        assert_eq!(vars, &[0, 1]);
        assert_eq!(script.blocks[2].vars.len(), 4);
        // Keys on each probe, with strings padded to the longer one.
        let script = check_ok(
            "pair x = tracepoint:sched:sched_wakeup[args.comm] -> tracepoint:sched:sched_switch[args.next_comm]",
        );
        assert_eq!(script.pairs[0].key, [Type::Str { len: 16 }]);
        let script = check_ok(
            "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read interval:s:5 { print(open(x)); }",
        );
        assert!(matches!(
            script.blocks.last().unwrap().stmts[..],
            [TypedStmt::PrintOpen { pair: 0, .. }]
        ));
        for (text, code, message) in [
            (
                "pair x = kprobe:a -> kprobe:b",
                Code::InvalidPair,
                "needs a key",
            ),
            (
                "pair x[tid] = kprobe:vfs_read[tid] -> kretprobe:vfs_read",
                Code::InvalidPair,
                "not both",
            ),
            (
                "pair x = kprobe:vfs_read[tid] -> kretprobe:vfs_read",
                Code::InvalidPair,
                "both need one",
            ),
            (
                "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read pair x[tid] = kprobe:vfs_write -> kretprobe:vfs_write",
                Code::InvalidPair,
                "already a pair",
            ),
            (
                "pair x[tid] = kprobe:vfs_read with { ns = 1 } -> kretprobe:vfs_read",
                Code::InvalidPair,
                "two values called `ns`",
            ),
            (
                "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read x:start { }",
                Code::InvalidProbe,
                "`x:end`",
            ),
            (
                "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read x:end { @ = hist(x.bytes); }",
                Code::UnknownName,
                "has no `bytes`",
            ),
            (
                "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read kprobe:vfs_write { @ = hist(x.ns); }",
                Code::Unsupported,
                "only be read in `x:end`",
            ),
            (
                "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read[comm]",
                Code::InvalidPair,
                "not both",
            ),
            (
                "pair x = kprobe:vfs_read[tid] -> kretprobe:vfs_read[comm]",
                Code::MapKeyMismatch,
                "at one probe but",
            ),
            (
                "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read x:end { $a = 1; } x:end { @ = sum($a); }",
                Code::UnsetVariable,
                "`$a`",
            ),
            (
                "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read END { print(open(y)); }",
                Code::UnknownName,
                "no pair called `y`",
            ),
            (
                "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read kprobe:vfs_write { print(open(x)); }",
                Code::Unsupported,
                "BEGIN, END and interval",
            ),
        ] {
            let err = check_err(text);
            assert_eq!(err.code, code, "{text}: {}", err.message);
            assert!(
                err.message.contains(message) || err.notes.iter().any(|n| n.contains(message)),
                "{text}: {}",
                err.message
            );
        }
    }

    #[test]
    fn substitutes_script_arguments() {
        let check_params = |text: &str, params: &[&str]| {
            let source = Source::new("-e", text).unwrap();
            let params: Vec<String> = params.iter().map(|p| p.to_string()).collect();
            check_with_params(
                &source,
                &parse(&source).unwrap(),
                &FakeTarget::new(),
                &params,
            )
        };
        let checked = check_params(
            "tracepoint:raw_syscalls:sys_enter /pid == $1 && comm == str($2) && $# == 3/ { @[$3] = count(); }",
            &["42", "bash", "-0x10"],
        )
        .unwrap();
        let key = first_key(&checked.script);
        assert_eq!(
            (&key.kind, key.ty),
            (&TypedExprKind::Int(-16i64 as u64), Type::I64)
        );
        let predicate = checked.script.blocks[0].predicate.as_ref().unwrap();
        let mut constants = Vec::new();
        let mut block = checked.script.blocks[0].clone();
        for_each_expr(&mut block, &mut |e| {
            if let TypedExprKind::Int(_) | TypedExprKind::Str(_) = e.kind {
                constants.push(e.kind.clone());
            }
        });
        assert!(constants.contains(&TypedExprKind::Int(42)), "{predicate:?}");
        assert!(constants.contains(&TypedExprKind::Str(b"bash".to_vec())));
        assert!(constants.contains(&TypedExprKind::Int(3)));
        for (text, params, code, message) in [
            (
                "BEGIN { printf(\"%d\\n\", $2); }",
                &["1"][..],
                Code::MissingArgument,
                "only 1 argument was given",
            ),
            (
                "BEGIN { printf(\"%d\\n\", $1); }",
                &[][..],
                Code::MissingArgument,
                "no arguments were given",
            ),
            (
                "BEGIN { printf(\"%d\\n\", $1); }",
                &["abc"][..],
                Code::TypeMismatch,
                "isn't an integer",
            ),
            (
                "BEGIN { $1 = 2; }",
                &["1"][..],
                Code::TypeMismatch,
                "can't be set",
            ),
        ] {
            let err = check_params(text, params).unwrap_err();
            assert_eq!(err.code, code, "{text}");
            assert!(err.message.contains(message), "{text}: {}", err.message);
        }
    }

    #[test]
    fn casts_integers_and_pointers() {
        // Integer casts are masks and shifts, so the constant evaluator
        // gives their results.
        for (text, value) in [
            ("(u8)0x1ff", 0xff),
            ("(u32)-1", 0xffff_ffff),
            ("(s8)0xff", u64::MAX),
            ("(int16)0x8000", 0xffff_ffff_ffff_8000),
            ("(s32)0x7fffffff", 0x7fff_ffff),
            ("(u64)-1", u64::MAX),
        ] {
            let script = check_ok(&format!(
                "tracepoint:raw_syscalls:sys_enter /{text} == 0/ {{ }}"
            ));
            let TypedExprKind::Binary { lhs, .. } =
                &script.blocks[0].predicate.as_ref().unwrap().kind
            else {
                panic!()
            };
            assert_eq!(evaluate(lhs, &[]), value, "{text}");
        }
        let script =
            check_ok("tracepoint:raw_syscalls:sys_enter { @[(s8)pid, (u16)pid] = count(); }");
        assert_eq!(script.maps[0].key, [Type::I64, Type::U64]);
        // A struct cast reads members through BTF.
        let script =
            check_ok("kprobe:vfs_read { @[((struct file *)args.buf)->f_flags] = count(); }");
        assert!(matches!(
            first_key(&script).kind,
            TypedExprKind::Load {
                size: 4,
                user: false,
                ..
            }
        ));
        let err = check_err("kprobe:vfs_read { @[((struct nope *)args.buf)->x] = count(); }");
        assert_eq!(err.code, Code::UnknownName);
        let err =
            check_err("uprobe:fake:main { @[((struct file *)args.arg0)->f_flags] = count(); }");
        assert_eq!(err.code, Code::Unsupported);
        assert!(err.message.contains("user memory"), "{}", err.message);
    }

    #[test]
    fn keeps_and_reads_map_values() {
        let script = check_ok(
            "tracepoint:raw_syscalls:sys_enter { @start[tid] = nsecs; @last = pid; }
             tracepoint:sched:sched_switch /@start[tid] != 0/ {
                 @us = hist((nsecs - @start[tid]) / 1000);
                 delete(@start[tid]);
             }",
        );
        assert_eq!(script.maps[0].value, MapValue::Value { signed: false });
        assert_eq!(script.maps[0].value.name(), "uint");
        assert_eq!(script.maps[1].value, MapValue::Value { signed: false });
        let predicate = script.blocks[1].predicate.as_ref().unwrap();
        let TypedExprKind::Binary { lhs, .. } = &predicate.kind else {
            panic!("{predicate:?}")
        };
        assert!(
            matches!(&lhs.kind, TypedExprKind::MapRead { map: MapId(0), keys } if keys.len() == 1)
        );
        // Assigning a signed value makes the map signed.
        let script =
            check_ok("tracepoint:raw_syscalls:sys_enter { @x[pid] = @x[pid] + 1; @x[pid] = pid; }");
        assert_eq!(script.maps[0].value, MapValue::Value { signed: true });
        for (text, code, message) in [
            (
                "tracepoint:raw_syscalls:sys_enter { @n = count(); @x = @n; }",
                Code::Unsupported,
                "each CPU keeps apart",
            ),
            (
                "tracepoint:raw_syscalls:sys_enter { @x = @nope; }",
                Code::UnknownName,
                "unknown map `@nope`",
            ),
            (
                "tracepoint:raw_syscalls:sys_enter { @x[pid] = 1; @y = @x[@x[pid]]; }",
                Code::Unsupported,
                "another map",
            ),
            (
                "tracepoint:raw_syscalls:sys_enter { @x = comm; }",
                Code::Unsupported,
                "only hold integers",
            ),
            (
                "tracepoint:raw_syscalls:sys_enter { @x = 1; @x = count(); }",
                Code::MapValueMismatch,
                "assigned values",
            ),
            (
                "tracepoint:raw_syscalls:sys_enter { @x = 1; } END { printf(\"%d\\n\", @x); }",
                Code::Unsupported,
                "print()",
            ),
            ("BEGIN { @x = 1; }", Code::Unsupported, "kernel probes"),
        ] {
            let err = check_err(text);
            assert_eq!(err.code, code, "{text}");
            assert!(
                err.message.contains(message) || err.notes.iter().any(|n| n.contains(message)),
                "{text}: {}",
                err.message
            );
        }
    }

    #[test]
    fn checks_time_and_identity_builtins() {
        let script = check_ok(
            "tracepoint:raw_syscalls:sys_enter { @[uid, gid, cgroup, nsecs / 1000, elapsed] = count(); }",
        );
        let keys: Vec<_> = match &script.blocks[0].stmts[0] {
            TypedStmt::Update { keys, .. } => keys.iter().map(|k| k.ty).collect(),
            other => panic!("{other:?}"),
        };
        // A literal is signed, so the division is too.
        assert_eq!(
            keys,
            [Type::U64, Type::U64, Type::U64, Type::I64, Type::U64]
        );
        // Userspace blocks have the time, but nothing about a task.
        check_ok("BEGIN { printf(\"%d %d\\n\", nsecs, elapsed); }");
        assert_eq!(
            check_err("BEGIN { printf(\"%d\\n\", uid); }").code,
            Code::Unsupported
        );
        assert_eq!(
            check_err("END { printf(\"%d\\n\", ppid); }").code,
            Code::Unsupported
        );
        // func is the function's name, as a string, one block per function.
        let script = check_ok("kprobe:vfs_read, kprobe:vfs_write { @[func] = count(); }");
        assert_eq!(script.blocks.len(), 2);
        assert_eq!(
            first_key(&script).kind,
            TypedExprKind::Str(b"vfs_read".to_vec())
        );
        assert_eq!(
            check_err("tracepoint:raw_syscalls:sys_enter { @[func] = count(); }").code,
            Code::Unsupported
        );
    }

    #[test]
    fn reads_ppid_and_curtask_members_through_btf() {
        let script =
            check_ok("tracepoint:raw_syscalls:sys_enter { @[ppid, curtask->pid] = count(); }");
        let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
            panic!()
        };
        // ppid: curtask->real_parent, then ->tgid of that.
        let TypedExprKind::Load { ptr, size: 4, .. } = &keys[0].kind else {
            panic!("{:?}", keys[0])
        };
        let TypedExprKind::Load { ptr, size: 8, .. } = &ptr.kind else {
            panic!("{ptr:?}")
        };
        assert_eq!(ptr.kind, TypedExprKind::Builtin(Builtin::CurTask));
        assert!(matches!(keys[1].kind, TypedExprKind::Load { size: 4, .. }));
        assert_eq!(keys[0].ty, Type::I64);
    }

    #[test]
    fn types_usdt_arguments() {
        let script = check_ok(
            "usdt:fake:app:start { @[args.arg0, args.arg1, args.arg2, args.arg3] = count(); }",
        );
        // Each site is a block, since its arguments are in other places.
        assert_eq!(script.blocks.len(), 2);
        let keys = |block: &TypedBlock| match &block.stmts[0] {
            TypedStmt::Update { keys, .. } => keys.clone(),
            other => panic!("{other:?}"),
        };
        let first = keys(&script.blocks[0]);
        assert_eq!(
            first[0].kind,
            TypedExprKind::Arg {
                offset: crate::arch::register_offset("rdi").unwrap(),
                size: 8
            }
        );
        assert_eq!(
            (&first[1].kind, first[1].ty),
            (
                &TypedExprKind::Arg {
                    offset: crate::arch::register_offset("esi").unwrap(),
                    size: 4
                },
                Type::I64
            )
        );
        assert!(
            matches!(
                &first[2].kind,
                TypedExprKind::Load { offset, size: 8, user: true, .. } if *offset == -8i32 as u32
            ),
            "{:?}",
            first[2]
        );
        assert_eq!(first[3].kind, TypedExprKind::Int(7));
        let second = keys(&script.blocks[1]);
        assert_eq!(
            second[0].kind,
            TypedExprKind::Arg {
                offset: crate::arch::register_offset("rax").unwrap(),
                size: 8
            }
        );
        assert_eq!(
            script.blocks[0].attach[0].name(),
            "usdt:/bin/fake:app:start"
        );
        // str() of a pointer in memory reads user memory through it.
        let script = check_ok("usdt:fake:app:other { @[str(args.arg0)] = count(); }");
        let TypedExprKind::ReadStr { ptr, user: true } = &first_key(&script).kind else {
            panic!()
        };
        assert!(matches!(ptr.kind, TypedExprKind::Load { user: true, .. }));
        // A semaphore is refused by name, and left out of a wildcard.
        let err = check_err("usdt:fake:app:guarded { @ = count(); }");
        assert_eq!(err.code, Code::Unsupported);
        assert!(err.message.contains("semaphore"), "{}", err.message);
        let source = Source::new("-e", "usdt:fake:app:* { @ = count(); }").unwrap();
        let checked = check(&source, &parse(&source).unwrap(), &FakeTarget::new()).unwrap();
        assert_eq!(checked.script.blocks.len(), 3);
        assert_eq!(checked.warnings[0].code, Code::Unsupported);
        let err = check_err("usdt:fake:nope { @ = count(); }");
        assert_eq!(err.code, Code::ProbeNotFound);
    }

    #[test]
    fn explains_what_user_probes_cant_see() {
        for (text, code, message) in [
            (
                "uprobe:fake:nope { @ = count(); }",
                Code::ProbeNotFound,
                "/bin/fake has no function matching `nope`",
            ),
            (
                "uprobe:nothing:main { @ = count(); }",
                Code::ProbeNotFound,
                "can't use `nothing`",
            ),
            (
                "uprobe:fake { @ = count(); }",
                Code::InvalidProbe,
                "`uprobe:fake` isn't a valid uprobe",
            ),
            (
                "uprobe:fake:elsewhere { @ = count(); }",
                Code::ProbeNotFound,
                "`elsewhere` in /bin/fake isn't in a part of the file that is loaded",
            ),
            (
                "uretprobe:fake:main { @[args.arg0] = count(); }",
                Code::ProbeUnverified,
                "can't read the arguments of uretprobe `main`",
            ),
            (
                "uprobe:fake:main { @[retval] = count(); }",
                Code::Unsupported,
                "uprobe `main` has no `retval`",
            ),
        ] {
            let err = check_err(text);
            assert_eq!(err.code, code, "{text}: {}", err.message);
            assert!(err.message.starts_with(message), "{text}: {}", err.message);
        }
    }

    #[test]
    fn keeps_stacks_to_map_keys() {
        let script = check_ok("profile:hz:99 { @[kstack, ustack, comm] = count(); }");
        assert_eq!(
            script.maps[0].key,
            [
                Type::Stack { user: false },
                Type::Stack { user: true },
                Type::Str { len: COMM_LEN }
            ]
        );
        for text in [
            "profile:hz:99 { printf(\"%d\\n\", kstack); }",
            "profile:hz:99 { $s = ustack; }",
            "profile:hz:99 /kstack == kstack/ { @ = count(); }",
        ] {
            let err = check_err(text);
            assert_eq!(err.code, Code::TypeMismatch, "{text}");
            assert!(
                err.message
                    .ends_with("can only be a map key, as in `@[kstack] = count()`")
                    || err
                        .message
                        .ends_with("can only be a map key, as in `@[ustack] = count()`"),
                "{text}: {}",
                err.message
            );
        }
        let err = check_err("profile:hz:99 { @ = sum(kstack); }");
        assert_eq!(err.code, Code::TypeMismatch);
        let err = check_err("BEGIN { @[kstack] = count(); }");
        assert_eq!(err.code, Code::Unsupported, "{}", err.message);
    }

    #[test]
    fn reads_profile_rates() {
        let rate = |text: &str| {
            let script = check_ok(&format!("{text} {{ @[cpu] = count(); }}"));
            assert_eq!(
                first_key(&script).kind,
                TypedExprKind::Builtin(Builtin::Cpu)
            );
            match &script.blocks[0].attach[..] {
                [point @ AttachPoint::Profile { rate, .. }] => (*rate, point.name()),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(
            rate("profile:hz:99"),
            (ProfileRate::Hz(99), "profile:hz:99".to_string())
        );
        assert_eq!(
            rate("profile:99hz"),
            (ProfileRate::Hz(99), "profile:hz:99".to_string())
        );
        assert_eq!(
            rate("profile:ms:10"),
            (ProfileRate::Period(10_000_000), "profile:ms:10".to_string())
        );
        assert_eq!(
            rate("profile:us:1500"),
            (
                ProfileRate::Period(1_500_000),
                "profile:us:1500".to_string()
            )
        );
        assert_eq!(rate("profile:2s").1, "profile:s:2");
        for (text, message) in [
            (
                "profile:hz:5000",
                "a profile probe can fire 1 to 1000 times",
            ),
            ("profile:hz:0", "a profile probe can fire 1 to 1000 times"),
            (
                "profile:us:10",
                "a profile probe's period must be between 1ms and 1h",
            ),
            ("profile:m:1", "unknown profile unit `m`"),
            ("profile", "`profile` isn't a valid profile probe"),
        ] {
            let err = check_err(&format!("{text} {{ @ = count(); }}"));
            assert_eq!(err.code, Code::InvalidProbe, "{text}");
            assert!(err.message.starts_with(message), "{text}: {}", err.message);
        }
        let err = check_err("profile:hz:99 { @[args.x] = count(); }");
        assert!(err.message.contains("no arguments"), "{}", err.message);
        let err = check_err("BEGIN { printf(\"%d\\n\", cpu); }");
        assert_eq!(err.code, Code::Unsupported, "{}", err.message);
    }

    #[test]
    fn explains_struct_access_errors() {
        for (text, code, message) in [
            (
                "args.file->f_path",
                Code::TypeMismatch,
                "this is `struct path`; pick a member, as in `.mnt`",
            ),
            (
                "args.file->nope",
                Code::UnknownName,
                "`struct file` has no member `nope`",
            ),
            (
                "args.file->f_path->dentry",
                Code::TypeMismatch,
                "`->` needs a pointer, but this is `struct path`; use `.`",
            ),
            (
                "args.count.x",
                Code::TypeMismatch,
                "this is `size_t`, which has no members",
            ),
            (
                "args.file->f_mode",
                Code::Unsupported,
                "`f_mode` is a bitfield",
            ),
            (
                "args.file->f_op->read",
                Code::TypeMismatch,
                "`struct file_operations` isn't defined in this kernel's BTF",
            ),
            (
                "str(args.file->f_flags)",
                Code::TypeMismatch,
                "`str()` needs a pointer, but this is `int`",
            ),
            ("args->file", Code::TypeMismatch, "`args` isn't a pointer"),
        ] {
            let err = check_err(&format!("kprobe:vfs_read {{ @[{text}] = count(); }}"));
            assert_eq!(err.code, code, "{text}: {}", err.message);
            assert!(err.message.starts_with(message), "{text}: {}", err.message);
        }
        let err = check_err("tracepoint:sched:sched_switch { @[args.prev_pid.x] = count(); }");
        assert_eq!(err.code, Code::Unsupported);
        assert!(
            err.message.contains("has no kernel type"),
            "{}",
            err.message
        );
        let err = check_err("kprobe:vfs_read { @[args.file->nope] = count(); }");
        assert!(
            err.notes[0].starts_with("its members are f_flags, f_path, f_inode"),
            "{:?}",
            err.notes
        );
    }

    #[test]
    fn expands_kernel_function_wildcards() {
        let script = check_ok("kprobe:vfs_* { @[probe, args.count] = count(); }");
        let names: Vec<String> = script
            .blocks
            .iter()
            .flat_map(|b| &b.attach)
            .map(AttachPoint::name)
            .collect();
        assert_eq!(names, ["kprobe:vfs_read", "kprobe:vfs_write"]);
        // `probe` split the block in two.
        assert_eq!(script.blocks.len(), 2);
        assert_eq!(
            first_key(&script).kind,
            TypedExprKind::Str(b"kprobe:vfs_read".to_vec())
        );
    }

    #[test]
    fn warns_when_kernel_functions_cant_be_checked() {
        let mut target = FakeTarget::new();
        target.unknown = true;
        let checked = check_with("kprobe:vfs_read { @ = count(); }", &target).unwrap();
        assert_eq!(checked.warnings[0].code, Code::ProbeUnverified);
        let err = check_with("kprobe:vfs_* { @ = count(); }", &target).unwrap_err();
        assert_eq!(err.code, Code::ProbeUnverified);
    }

    #[test]
    fn checks_the_milestone_one_script() {
        let script = check_ok(&format!("{SYS_ENTER} /pid != 0/ {{ @[comm] = count(); }}"));
        assert_eq!(
            script.maps,
            [MapInfo {
                name: None,
                key: vec![Type::Str { len: COMM_LEN }],
                value: MapValue::Count,
                span: Span::new(47, 54),
            }]
        );
        let block = &script.blocks[0];
        assert_eq!(
            block.attach,
            [AttachPoint::Tracepoint {
                category: "raw_syscalls".to_string(),
                name: "sys_enter".to_string(),
                span: Span::new(0, 33),
            }]
        );
        let predicate = block.predicate.as_ref().unwrap();
        let TypedExprKind::Binary { op, lhs, rhs } = &predicate.kind else {
            panic!("{predicate:?}");
        };
        assert_eq!(*op, BinaryOp::Ne);
        assert_eq!(lhs.kind, TypedExprKind::Builtin(Builtin::Pid));
        assert_eq!(rhs.kind, TypedExprKind::Int(0));
        let [TypedStmt::Update { map, keys, .. }] = block.stmts.as_slice() else {
            panic!("{:?}", block.stmts);
        };
        assert_eq!(*map, MapId(0));
        assert_eq!(keys[0].kind, TypedExprKind::Builtin(Builtin::Comm));
    }

    #[test]
    fn shares_maps_between_statements_and_blocks() {
        let script = check_ok(&format!(
            "{SYS_ENTER} {{ @a[pid] = count(); @b = count(); }}\n\
             tracepoint:sched:sched_switch {{ @a[tid + 1] = count(); }}"
        ));
        let names: Vec<_> = script.maps.iter().map(MapInfo::display_name).collect();
        assert_eq!(names, ["@a", "@b"]);
        assert_eq!(script.maps[1].key, []);
        let TypedStmt::Update { map, .. } = &script.blocks[1].stmts[0] else {
            panic!()
        };
        assert_eq!(*map, MapId(0));
    }

    #[test]
    fn reports_map_key_mismatches() {
        let err = check_err(&format!(
            "{SYS_ENTER} {{ @a[pid] = count();\n@a[comm, pid] = count(); }}"
        ));
        assert_eq!(err.code, Code::MapKeyMismatch);
        assert_eq!(err.message, "`@a` is used with a different key than before");
        assert_eq!(
            err.notes,
            [
                "here the key is (a string of up to 16 bytes, an integer), but on line 1 it is an integer"
            ]
        );
    }

    #[test]
    fn looks_up_every_probe_in_the_target() {
        let target = FakeTarget::new();
        check_with(
            &format!("{SYS_ENTER}, tracepoint:sched:sched_switch {{ }}"),
            &target,
        )
        .unwrap();
        assert_eq!(
            *target.lookups.borrow(),
            ["raw_syscalls:sys_enter", "sched:sched_switch"]
        );

        let err = check_err("tracepoint:raw_syscalls:sys_entr { }");
        assert_eq!(err.code, Code::ProbeNotFound);
        assert_eq!(
            err.message,
            "tracepoint `raw_syscalls:sys_entr` doesn't exist on this host"
        );
    }

    #[test]
    fn warns_when_a_probe_cant_be_checked() {
        let target = FakeTarget {
            unknown: true,
            ..FakeTarget::new()
        };
        let checked = check_with(&format!("{SYS_ENTER} {{ }}"), &target).unwrap();
        let [warning] = checked.warnings.as_slice() else {
            panic!("{:?}", checked.warnings);
        };
        assert_eq!(warning.code, Code::ProbeUnverified);
        assert_eq!(
            warning.severity,
            crate::syntax::diagnostic::Severity::Warning
        );
    }

    fn attached(script: &TypedScript) -> Vec<String> {
        script.blocks[0]
            .attach
            .iter()
            .map(|a| a.name().trim_start_matches("tracepoint:").to_string())
            .collect()
    }

    #[test]
    fn expands_wildcard_probes() {
        let script = check_ok("tracepoint:sched:* { @[comm] = count(); }");
        assert_eq!(
            attached(&script),
            [
                "sched:sched_process_exec",
                "sched:sched_switch",
                "sched:sched_wakeup"
            ]
        );
        // A tracepoint named twice is attached once.
        let script = check_ok(
            "tracepoint:sched:sched_switch, tracepoint:sched:sched_s* { @[comm] = count(); }",
        );
        assert_eq!(attached(&script), ["sched:sched_switch"]);
        // An argument every match has, at the same place.
        let script = check_ok("tracepoint:s*:sys_enter_open* { @[args.dfd] = count(); }");
        assert_eq!(attached(&script), ["syscalls:sys_enter_openat"]);
    }

    #[test]
    fn names_the_probe_that_fired() {
        let script = check_ok(
            r#"tracepoint:sched:sched_s*, tracepoint:sched:sched_wakeup { @[probe] = count(); }
               tracepoint:raw_syscalls:sys_enter /probe != "x"/ { @[probe] = count(); }
               BEGIN { printf("%s\n", probe); }"#,
        );
        let probes: Vec<_> = script
            .blocks
            .iter()
            .map(|block| {
                let attach = block.attach.len();
                let name = match &block.stmts[0] {
                    TypedStmt::Update { keys, .. } => &keys[0],
                    TypedStmt::Printf { args, .. } => &args[0],
                    other => panic!("{other:?}"),
                };
                let TypedExprKind::Str(bytes) = &name.kind else {
                    panic!("{name:?}");
                };
                assert_eq!(name.ty, Type::Str { len: PROBE_LEN });
                (attach, String::from_utf8(bytes.clone()).unwrap())
            })
            .collect();
        assert_eq!(
            probes,
            [
                (1, "tracepoint:sched:sched_switch".to_string()),
                (1, "tracepoint:sched:sched_wakeup".to_string()),
                (1, "tracepoint:raw_syscalls:sys_enter".to_string()),
                (0, "BEGIN".to_string()),
            ]
        );
        // One map, keyed the same way from every block.
        assert_eq!(script.maps.len(), 1);
        // The predicate's `probe` was replaced too.
        let Some(predicate) = &script.blocks[2].predicate else {
            panic!()
        };
        let TypedExprKind::Binary { lhs, .. } = &predicate.kind else {
            panic!("{predicate:?}")
        };
        assert_eq!(
            lhs.kind,
            TypedExprKind::Str(b"tracepoint:raw_syscalls:sys_enter".to_vec())
        );
        // A block that doesn't use `probe` isn't split.
        let script = check_ok("tracepoint:sched:* { @[comm] = count(); }");
        assert_eq!(script.blocks.len(), 1);
    }

    #[test]
    fn limits_the_probes_a_script_attaches() {
        let text = "tracepoint:raw_syscalls:sys_enter { @a = count(); } tracepoint:sched:* { @b = count(); }";
        let script = check_ok(text);
        assert!(check_probe_limit(&script, 4).is_ok());
        let err = check_probe_limit(&script, 3).unwrap_err();
        assert_eq!(err.code, Code::TooManyProbes);
        assert_eq!(
            err.message,
            "the script attaches to 4 probes, over the limit of 3; this matches 3"
        );
        // It points at the wildcard.
        assert_eq!(
            err.span.start as usize,
            text.find("tracepoint:sched").unwrap()
        );
    }

    #[test]
    fn reports_wildcards_that_cant_be_expanded() {
        let err = check_err("tracepoint:nope:* { }");
        assert_eq!(err.code, Code::ProbeNotFound);
        let target = FakeTarget {
            unknown: true,
            ..FakeTarget::new()
        };
        let err = check_with("tracepoint:sched:* { }", &target).unwrap_err();
        assert_eq!(err.code, Code::ProbeUnverified);
        // An argument some matches lack, or have elsewhere.
        let err = check_err("tracepoint:sched:* { @[args.pid] = count(); }");
        assert_eq!(err.code, Code::UnknownName);
        assert!(err.message.contains("sched_switch"), "{}", err.message);
        let err = check_err(
            "tracepoint:sched:sched_process_exec, tracepoint:sched:sched_wakeup { @[args.pid] = count(); }",
        );
        assert_eq!(err.code, Code::TypeMismatch);
        assert_eq!(
            err.notes,
            [
                "it is `pid_t` at offset 12 in `sched:sched_process_exec`, but `pid_t` at offset 24 in `sched:sched_wakeup`"
            ]
        );
    }

    #[test]
    fn rejects_bad_probes_before_touching_the_target() {
        let target = FakeTarget::new();
        for (text, code) in [
            ("tracepoint:..:x { }", Code::InvalidProbe),
            ("tracepoint:a:b:c { }", Code::InvalidProbe),
            ("tracepoint:raw_syscalls { }", Code::InvalidProbe),
            ("hardware:cycles:1000 { }", Code::UnsupportedProbe),
            ("interval:s:0 { }", Code::InvalidProbe),
            ("interval:h:1 { }", Code::InvalidProbe),
            ("interval:5ms { }", Code::InvalidProbe),
            ("interval:s { }", Code::InvalidProbe),
            ("interval:s:x { }", Code::InvalidProbe),
            ("interval:s:86401 { }", Code::InvalidProbe),
            ("interval:s:1, tracepoint:a:b { }", Code::InvalidProbe),
            ("interval:s:1 /1/ { }", Code::InvalidProbe),
            ("tracepint:a:b { }", Code::InvalidProbe),
        ] {
            let err = check_with(text, &target).expect_err(text);
            assert_eq!(err.code, code, "{text}");
        }
        assert!(target.lookups.borrow().is_empty());
    }

    #[test]
    fn types_predicates() {
        check_ok(&format!(
            "{SYS_ENTER} /pid > 100 && !(tid == 3) || -1 / 2/ {{ }}"
        ));
        let err = check_err(&format!("{SYS_ENTER} /comm/ {{ }}"));
        assert_eq!(err.code, Code::TypeMismatch);
        assert_eq!(
            err.message,
            "a predicate must be an integer, but this is a string of up to 16 bytes"
        );
        let err = check_err(&format!("{SYS_ENTER} /comm == 1/ {{ }}"));
        assert_eq!(
            err.message,
            "`==` can't compare a string of up to 16 bytes with an integer"
        );
    }

    // The type of the predicate, which is a lone expression.
    fn predicate_type(predicate: &str) -> Type {
        let script = check_ok(&format!("{SYS_ENTER} /{predicate}/ {{ }}"));
        script.blocks[0].predicate.as_ref().unwrap().ty
    }

    #[test]
    fn tracks_signedness() {
        for (expr, ty) in [
            ("1", Type::I64),
            ("9223372036854775807", Type::I64),
            ("9223372036854775808", Type::U64),
            ("pid", Type::U64),
            ("pid + tid", Type::U64),
            // Signed wins when the sides differ.
            ("pid + 1", Type::I64),
            ("pid / -2", Type::I64),
            ("-pid", Type::I64),
            ("~pid", Type::U64),
            ("~1", Type::I64),
            // Shifts follow the left side.
            ("pid >> 1", Type::U64),
            ("1 << pid", Type::I64),
            // Comparisons and logic give 0 or 1.
            ("pid < tid", Type::I64),
            ("!pid", Type::I64),
            ("pid && tid", Type::I64),
        ] {
            assert_eq!(predicate_type(expr), ty, "{expr}");
        }
        assert!(operation_is_signed(BinaryOp::Lt, Type::U64, Type::I64));
        assert!(!operation_is_signed(BinaryOp::Lt, Type::U64, Type::U64));
        assert!(!operation_is_signed(BinaryOp::Shr, Type::U64, Type::I64));
    }

    #[test]
    fn map_keys_become_signed_if_any_use_is() {
        let script = check_ok(&format!(
            "{SYS_ENTER} {{ @[pid, comm] = count(); @[-1, comm] = count(); }}"
        ));
        assert_eq!(script.maps[0].key, [Type::I64, Type::Str { len: COMM_LEN }]);
        let err = check_err(&format!(
            "{SYS_ENTER} {{ @[pid] = count(); @[comm] = count(); }}"
        ));
        assert_eq!(err.code, Code::MapKeyMismatch);
    }

    #[test]
    fn checks_printf_formats_and_arguments() {
        let script = check_ok(&format!(
            "{SYS_ENTER} {{ printf(\"%s %d\\n\", comm, pid); printf(\"hi\"); exit(); }}"
        ));
        assert_eq!(
            script.formats,
            [
                FormatInfo {
                    text: "%s %d\n".to_string(),
                    args: vec![Type::Str { len: COMM_LEN }, Type::U64],
                },
                FormatInfo {
                    text: "hi".to_string(),
                    args: vec![],
                },
            ]
        );
        assert!(matches!(script.blocks[0].stmts[2], TypedStmt::Exit { .. }));
        for (body, code, message) in [
            ("printf()", Code::WrongArgCount, "needs a format string"),
            (
                "printf(pid)",
                Code::InvalidFormat,
                "must be a string literal",
            ),
            (
                "printf(\"%q\")",
                Code::InvalidFormat,
                "unknown conversion `%q`",
            ),
            (
                "printf(\"%d %d\", pid)",
                Code::WrongArgCount,
                "the format has 2 conversions, but 1 argument follows",
            ),
            (
                "printf(\"x\", pid, tid)",
                Code::WrongArgCount,
                "the format has 0 conversions, but 2 arguments follow",
            ),
            (
                "printf(\"%d\", comm)",
                Code::TypeMismatch,
                "needs an integer",
            ),
            ("printf(\"%s\", pid)", Code::TypeMismatch, "needs a string"),
            (
                "exit(1)",
                Code::WrongArgCount,
                "`exit()` takes no arguments",
            ),
            ("pid", Code::Unsupported, "this statement does nothing"),
        ] {
            let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
            assert_eq!(err.code, code, "{body}");
            assert!(err.message.contains(message), "{body}: {}", err.message);
        }
        let many = vec!["pid"; MAX_PRINTF_ARGS + 1].join(", ");
        let format = "%d".repeat(MAX_PRINTF_ARGS + 1);
        let err = check_err(&format!("{SYS_ENTER} {{ printf(\"{format}\", {many}); }}"));
        assert!(err.message.contains("at most 16"), "{}", err.message);
    }

    #[test]
    fn warns_about_statements_after_exit() {
        let text = format!("{SYS_ENTER} {{ exit(); @a = count(); @b = count(); }}");
        let checked = check_with(&text, &FakeTarget::new()).unwrap();
        let [warning] = &checked.warnings[..] else {
            panic!("{:?}", checked.warnings)
        };
        assert_eq!(warning.code, Code::UnreachableCode);
        assert_eq!(&text[warning.span.range()], "@a = count(); @b = count()");
    }

    // The same expressions as the kernel test `computes_integers_in_the_kernel`
    // in runtime.rs, so userspace and the kernel are known to agree.
    #[test]
    fn evaluates_like_the_kernel() {
        for (expr, expected) in [
            ("-7 / 2", -3),
            ("-7 % 2", -1),
            ("7 / -2", -3),
            ("7 % -2", 1),
            ("-7 / -2", 3),
            ("-7 % -2", -1),
            ("-7 / 0", 0),
            ("-7 % 0", -7),
            ("(-9223372036854775807 - 1) / -1", i64::MIN),
            ("-8 >> 1", -4),
            ("-1 < 1", 1),
            ("-1 >= 0", 0),
            ("~0 / 2", 0),
            ("18446744073709551615 / 18446744073709551615", 1),
            ("18446744073709551615 > 1 + 0", 0),
            ("1 << 65", 2),
            ("0 && 1 / 0", 0),
            ("2 || 0", 1),
            ("!5 + !0", 1),
        ] {
            let script = check_ok(&format!("BEGIN {{ printf(\"%d\", {expr}); }}"));
            let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[0] else {
                panic!()
            };
            assert_eq!(evaluate(&args[0], &[]) as i64, expected, "{expr}");
        }
    }

    #[test]
    fn checks_begin_and_end_blocks() {
        let script = check_ok(&format!(
            "END {{ print(@n); clear(@n); exit(); }} BEGIN {{ printf(\"hi\\n\"); }} {SYS_ENTER} {{ @n = count(); }}"
        ));
        let kinds: Vec<_> = script.blocks.iter().map(|b| b.kind).collect();
        assert_eq!(kinds, [BlockKind::End, BlockKind::Begin, BlockKind::Probe]);
        assert_eq!(
            script.blocks[0].stmts[..2],
            [
                TypedStmt::Print {
                    map: MapId(0),
                    span: Span::new(6, 15)
                },
                TypedStmt::Clear {
                    map: MapId(0),
                    span: Span::new(17, 26)
                },
            ]
        );
        for (text, code, message) in [
            (
                "BEGIN { printf(\"%d\", pid); }",
                Code::Unsupported,
                "BEGIN, END and interval blocks don't have it",
            ),
            (
                "BEGIN { @x = count(); }",
                Code::Unsupported,
                "only be updated in kernel probes",
            ),
            (
                "BEGIN { print(@nope); }",
                Code::UnknownName,
                "unknown map `@nope`",
            ),
            ("BEGIN { print(1); }", Code::TypeMismatch, "takes a map"),
            ("BEGIN { clear(); }", Code::WrongArgCount, "takes one map"),
            (
                "BEGIN, END { }",
                Code::InvalidProbe,
                "must be the only probe",
            ),
            (
                &format!("{SYS_ENTER}, BEGIN {{ }}"),
                Code::InvalidProbe,
                "must be the only probe",
            ),
            (
                "BEGIN /1/ { }",
                Code::InvalidProbe,
                "can't have a predicate",
            ),
            (
                &format!("{SYS_ENTER} {{ @n = count(); print(@n); }}"),
                Code::Unsupported,
                "only be used in BEGIN, END and interval",
            ),
        ] {
            let err = check_err(text);
            assert_eq!(err.code, code, "{text}");
            assert!(err.message.contains(message), "{text}: {}", err.message);
        }
    }

    // The key types of the first map, for a script with one statement.
    fn key_types(text: &str) -> Vec<Type> {
        check_ok(text).maps[0].key.clone()
    }

    #[test]
    fn types_tracepoint_arguments() {
        assert_eq!(
            key_types(
                "tracepoint:sched:sched_switch { @[args.prev_pid, args.next_comm] = count(); }"
            ),
            [Type::I64, Type::Str { len: 16 }]
        );
        // A syscall's `int` is signed even though the format says signed:0.
        let script = check_ok(
            "tracepoint:syscalls:sys_enter_openat /args.dfd < 0/ { @a[str(args.filename)] = count(); @b[str(args.filename, 8)] = count(); }",
        );
        let predicate = script.blocks[0].predicate.as_ref().unwrap();
        let TypedExprKind::Binary { lhs, .. } = &predicate.kind else {
            panic!()
        };
        assert_eq!(
            lhs.kind,
            TypedExprKind::Arg {
                offset: 16,
                size: 4
            }
        );
        assert_eq!(lhs.ty, Type::I64);
        let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
            panic!()
        };
        assert_eq!(
            keys[0].ty,
            Type::Str {
                len: DEFAULT_STR_LEN
            }
        );
        assert!(matches!(
            keys[0].kind,
            TypedExprKind::ReadStr { user: true, .. }
        ));
    }

    #[test]
    fn explains_bad_arguments() {
        for (text, code, message) in [
            (
                "tracepoint:sched:sched_switch { @[args.nope] = count(); }",
                Code::UnknownName,
                "tracepoint `sched:sched_switch` has no argument `nope`",
            ),
            (
                "tracepoint:sched:sched_process_exec { @[args.filename] = count(); }",
                Code::Unsupported,
                "`args.filename` is `__data_loc char[]`, and dynamic strings (`__data_loc`) aren't supported yet",
            ),
            (
                "tracepoint:raw_syscalls:sys_enter { @[args.args] = count(); }",
                Code::Unsupported,
                "arrays other than `char[N]` aren't supported yet",
            ),
            (
                "tracepoint:sched:sched_switch { @[args] = count(); }",
                Code::TypeMismatch,
                "`args` needs a field",
            ),
            (
                "tracepoint:sched:sched_switch { @[comm.x] = count(); }",
                Code::Unsupported,
                "`comm` has no kernel type",
            ),
            (
                "BEGIN { printf(\"%d\", args.x); }",
                Code::Unsupported,
                "BEGIN, END and interval blocks don't have it",
            ),
            (
                "tracepoint:sched:sched_switch, tracepoint:sched:sched_process_exec { @[args.prev_pid] = count(); }",
                Code::UnknownName,
                "`sched:sched_process_exec` has no argument `prev_pid`",
            ),
            (
                "tracepoint:sched:sched_switch { @[str(args.prev_pid)] = count(); }",
                Code::TypeMismatch,
                "`str()` needs a pointer, but `args.prev_pid` is `pid_t`",
            ),
            (
                "tracepoint:sched:sched_switch { @[str(pid)] = count(); }",
                Code::Unsupported,
                "only reads pointer arguments",
            ),
            (
                "tracepoint:syscalls:sys_enter_openat { @[str(args.filename, 0)] = count(); }",
                Code::TypeMismatch,
                "a number from 1 to 256",
            ),
            (
                "tracepoint:sched:sched_switch /args.next_comm/ { }",
                Code::TypeMismatch,
                "must be an integer",
            ),
        ] {
            let err = check_err(text);
            assert_eq!(err.code, code, "{text}");
            assert!(err.message.contains(message), "{text}: {}", err.message);
        }
        let err = check_err("tracepoint:sched:sched_switch { @[args.nope] = count(); }");
        assert_eq!(
            err.notes,
            ["its arguments are prev_comm, prev_pid, next_comm, next_pid"]
        );
        let target = FakeTarget {
            unknown: true,
            ..FakeTarget::new()
        };
        let err = check_with(
            "tracepoint:sched:sched_switch { @[args.next_pid] = count(); }",
            &target,
        )
        .unwrap_err();
        assert_eq!(
            err.message,
            "can't read the arguments of tracepoint `sched:sched_switch`: permission denied"
        );
    }

    #[test]
    fn checks_aggregates() {
        let script = check_ok(&format!(
            "{SYS_ENTER} {{ @s = sum(pid); @s = sum(-1); @m[comm] = min(args.id); @x = max(pid); @a = avg(tid); }}"
        ));
        let values: Vec<_> = script.maps.iter().map(|m| m.value).collect();
        assert_eq!(
            values,
            [
                // Signed wins, as for keys.
                MapValue::Sum { signed: true },
                MapValue::Min { signed: true },
                MapValue::Max { signed: false },
                MapValue::Avg { signed: false },
            ]
        );
        assert_eq!(values[0].name(), "sum(int)");
        assert_eq!(MapValue::Count.name(), "count()");
        for (body, code, message) in [
            (
                "@x = count(); @x = sum(1)",
                Code::MapValueMismatch,
                "`@x` holds `count()` values, so it can't take `sum()` here",
            ),
            (
                "@x = sum()",
                Code::WrongArgCount,
                "`sum()` takes one integer",
            ),
            (
                "@x = min(1, 2)",
                Code::WrongArgCount,
                "`min()` takes one integer",
            ),
            (
                "@x = count(1)",
                Code::WrongArgCount,
                "`count()` takes no arguments",
            ),
            (
                "@x = avg(comm)",
                Code::TypeMismatch,
                "the argument of `avg()` must be an integer",
            ),
            (
                "@x = printf(\"x\")",
                Code::TypeMismatch,
                "`printf()` gives no value",
            ),
            (
                "@[sum(1)] = count()",
                Code::Unsupported,
                "`sum()` can only be assigned to a map",
            ),
        ] {
            let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
            assert_eq!(err.code, code, "{body}");
            assert!(err.message.contains(message), "{body}: {}", err.message);
        }
    }

    #[test]
    fn checks_scratch_variables() {
        const OPENAT: &str = "tracepoint:syscalls:sys_enter_openat";
        let script = check_ok(&format!(
            "{OPENAT} {{ $x = pid; $x += 1; $s = str(args.filename); $s = comm; @[$x, $s] = count(); }}"
        ));
        let block = &script.blocks[0];
        // `$s` keeps room for its longest string.
        assert_eq!(block.vars, [8, 64]);
        assert_eq!(script.maps[0].key, [Type::I64, Type::Str { len: 16 }]);
        let [
            TypedStmt::Let { var: 0, .. },
            TypedStmt::Let { var: 0, value, .. },
            ..,
        ] = block.stmts.as_slice()
        else {
            panic!("{:?}", block.stmts);
        };
        // `$x += 1` reads `$x`.
        let TypedExprKind::Binary {
            op: BinaryOp::Add,
            lhs,
            ..
        } = &value.kind
        else {
            panic!("{value:?}")
        };
        assert_eq!(lhs.kind, TypedExprKind::Var(0));

        for (body, code, message) in [
            (
                "@[$y] = count()",
                Code::UnsetVariable,
                "`$y` is used before it is set",
            ),
            (
                "@[$y] = count(); $y = 1",
                Code::UnsetVariable,
                "`$y` is used before it is set",
            ),
            (
                "$x = 1; $x = comm",
                Code::TypeMismatch,
                "`$x` holds an integer, so it can't be set to",
            ),
            ("$s = comm; $s += 1", Code::TypeMismatch, ""),
        ] {
            let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
            assert_eq!(err.code, code, "{body}");
            assert!(err.message.contains(message), "{body}: {}", err.message);
        }

        // Each block has its own variables, and they are unset in the
        // predicate, which runs first.
        let err = check_err(&format!(
            "{SYS_ENTER} {{ $x = 1; }} {SYS_ENTER} {{ @[$x] = count(); }}"
        ));
        assert_eq!(err.code, Code::UnsetVariable);
        let err = check_err(&format!("{SYS_ENTER} /$x/ {{ $x = 1; }}"));
        assert_eq!(err.code, Code::UnsetVariable);

        let many: String = (0..17)
            .map(|i| format!("$s{i} = str(args.filename, 256); "))
            .collect();
        let err = check_err(&format!("{OPENAT} {{ {many} }}"));
        assert_eq!(err.code, Code::TooManyVariables);
        assert!(err.message.contains("4352 bytes"), "{}", err.message);

        // Userspace blocks can set integers.
        let script = check_ok("BEGIN { $n = 6; $n *= 7; printf(\"%d\\n\", $n); }");
        let [
            TypedStmt::Let { .. },
            TypedStmt::Let { value, .. },
            TypedStmt::Printf { args, .. },
        ] = script.blocks[0].stmts.as_slice()
        else {
            panic!()
        };
        let mut vars = vec![Value::Int(6)];
        vars[0] = Value::Int(evaluate(value, &vars) as i64);
        assert_eq!(evaluate(&args[0], &vars), 42);
    }

    #[test]
    fn checks_delete() {
        let script = check_ok(&format!(
            "{SYS_ENTER} {{ @[tid, comm] = sum(1); delete(@[tid - 1, comm]); }}"
        ));
        let TypedStmt::Delete { map, keys, .. } = &script.blocks[0].stmts[1] else {
            panic!("{:?}", script.blocks[0].stmts)
        };
        assert_eq!(map.0, 0);
        assert_eq!(keys.len(), 2);
        // `tid - 1` is signed, so signed wins for the key, as for an update.
        assert_eq!(script.maps[0].key[0], Type::I64);

        for (body, code, message) in [
            ("delete(@x[1])", Code::UnknownName, "unknown map `@x`"),
            (
                "@x = count(); delete(@x)",
                Code::TypeMismatch,
                "`@x` has no key",
            ),
            (
                "@x[1] = count(); delete(@x)",
                Code::MapKeyMismatch,
                "a different key",
            ),
            (
                "@x[1] = count(); delete(@x[comm])",
                Code::MapKeyMismatch,
                "a different key",
            ),
            (
                "@x[1] = hist(1); delete(@x[1])",
                Code::Unsupported,
                "from a histogram",
            ),
            ("delete(1)", Code::TypeMismatch, "takes a map entry"),
            ("delete()", Code::WrongArgCount, "takes one map entry"),
        ] {
            let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
            assert_eq!(err.code, code, "{body}");
            assert!(err.message.contains(message), "{body}: {}", err.message);
        }
        let err = check_err(&format!(
            "{SYS_ENTER} {{ @x[1] = count(); }} END {{ delete(@x[1]); }}"
        ));
        assert_eq!(err.code, Code::Unsupported);
    }

    #[test]
    fn checks_interval_probes() {
        let script = check_ok(&format!(
            "interval:s:2 {{ print(@n); clear(@n); }} interval:250ms {{ $x = 1; printf(\"%d\\n\", $x); }} interval:ms:10 {{ exit(); }} {SYS_ENTER} {{ @n = count(); }}"
        ));
        let periods: Vec<_> = script
            .blocks
            .iter()
            .filter_map(|b| match b.kind {
                BlockKind::Interval { period } => Some(period),
                _ => None,
            })
            .collect();
        assert_eq!(
            periods,
            [
                Duration::from_secs(2),
                Duration::from_millis(250),
                Duration::from_millis(10)
            ]
        );
        // Like BEGIN and END, interval blocks don't describe an event.
        let err = check_err("interval:s:1 { printf(\"%d\", pid); }");
        assert!(
            err.message.contains("interval blocks don't have it"),
            "{}",
            err.message
        );
        let err = check_err("interval:s:1 { @x = count(); }");
        assert_eq!(err.code, Code::Unsupported);
        let err = check_err(&format!("{SYS_ENTER}, interval:s:1 {{ }}"));
        assert_eq!(err.code, Code::InvalidProbe);
        assert!(
            err.message.contains("only probe in its block"),
            "{}",
            err.message
        );
    }

    #[test]
    fn compares_strings() {
        let script = check_ok(&format!(
            "{SYS_ENTER} /comm == \"bash\" || comm != \"sh\"/ {{ $s = \"x\"; @[\"key\", $s == comm] = count(); printf(\"%s\\n\", \"hi\"); }}"
        ));
        let block = &script.blocks[0];
        let Some(TypedExpr {
            kind: TypedExprKind::Binary { lhs, .. },
            ..
        }) = &block.predicate
        else {
            panic!()
        };
        let TypedExprKind::Binary {
            op: BinaryOp::Eq,
            rhs,
            ..
        } = &lhs.kind
        else {
            panic!("{lhs:?}")
        };
        assert_eq!(rhs.kind, TypedExprKind::Str(b"bash".to_vec()));
        // The length counts the NUL.
        assert_eq!(rhs.ty, Type::Str { len: 5 });
        assert_eq!(script.maps[0].key, [Type::Str { len: 4 }, Type::I64]);

        for (body, message) in [
            (
                "@[comm < \"a\"] = count()",
                "strings can only be compared with `==` and `!=`",
            ),
            (
                "@[comm == 1] = count()",
                "`==` can't compare a string of up to 16 bytes with an integer",
            ),
            (
                "@[1 != comm] = count()",
                "`!=` can't compare an integer with a string",
            ),
            (
                "@[comm + 1] = count()",
                "each side of `+` must be an integer",
            ),
            ("@[\"a\\0b\"] = count()", "strings can't contain"),
        ] {
            let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
            assert_eq!(err.code, Code::TypeMismatch, "{body}");
            assert!(err.message.contains(message), "{body}: {}", err.message);
        }
        let long = "x".repeat(256);
        let err = check_err(&format!("{SYS_ENTER} {{ @[\"{long}\"] = count(); }}"));
        assert!(err.message.contains("257 bytes"), "{}", err.message);

        // Userspace blocks compare literals and variables holding them.
        let script = check_ok(
            "BEGIN { $s = \"abc\"; printf(\"%d %d %s\", $s == \"abc\", $s == \"ab\", $s); }",
        );
        let [TypedStmt::Let { value, .. }, TypedStmt::Printf { args, .. }] =
            script.blocks[0].stmts.as_slice()
        else {
            panic!()
        };
        let vars = [Value::Str(evaluate_str(value, &[]).to_vec())];
        assert_eq!(evaluate(&args[0], &vars), 1);
        assert_eq!(evaluate(&args[1], &vars), 0);
        assert_eq!(evaluate_str(&args[2], &vars), b"abc");
    }

    #[test]
    fn tells_unknown_names_from_later_features() {
        for (body, code, message) in [
            ("@[foo] = count()", Code::UnknownName, "unknown name `foo`"),
            (
                "@[username] = count()",
                Code::Unsupported,
                "`username` isn't supported yet",
            ),
            (
                "@[f()] = count()",
                Code::UnknownFunction,
                "unknown function `f()`",
            ),
            (
                "@[delete(1)] = count()",
                Code::TypeMismatch,
                "`delete()` gives no value, so it must be a statement of its own",
            ),
            (
                "$x = count()",
                Code::Unsupported,
                "`count()` can only be assigned to a map, as in `@[comm] = count()`",
            ),
            (
                "@ += count()",
                Code::Unsupported,
                "compound assignment such as `+=` isn't supported yet",
            ),
            (
                "count()",
                Code::Unsupported,
                "`count()` can only be assigned to a map, as in `@[comm] = count()`",
            ),
            (
                "@[count()] = count()",
                Code::Unsupported,
                "`count()` can only be assigned to a map, as in `@[comm] = count()`",
            ),
            (
                "@ = count(1, 2)",
                Code::WrongArgCount,
                "`count()` takes no arguments",
            ),
        ] {
            let err = check_err(&format!("{SYS_ENTER} {{ {body} }}"));
            assert_eq!((err.code, err.message.as_str()), (code, message), "{body}");
        }
    }
}
