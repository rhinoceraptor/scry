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
mod tests;
