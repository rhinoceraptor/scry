//! The checked script: its blocks, statements and expressions.

use super::*;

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

impl TypedExpr {
    /// An unsigned constant.
    pub(super) fn uint(value: u64, span: Span) -> TypedExpr {
        TypedExpr {
            kind: TypedExprKind::Int(value),
            ty: Type::U64,
            span,
        }
    }

    /// `lhs op rhs`, with a result of type `ty`.
    pub(super) fn binary(
        op: BinaryOp,
        lhs: TypedExpr,
        rhs: TypedExpr,
        ty: Type,
        span: Span,
    ) -> TypedExpr {
        TypedExpr {
            kind: TypedExprKind::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            },
            ty,
            span,
        }
    }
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
