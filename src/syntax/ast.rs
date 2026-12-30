//! The syntax tree built by the parser. Every node has the span of the script
//! that it came from.
//!
//! The tree represents what the script says, even if that doesn't make sense.
//! The type checker decides whether a probe exists, whether a builtin is
//! known, and whether a function has the right arguments.

use super::macros::MacroUse;
use super::span::Span;

/// A whole script: one or more probe blocks, in source order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub probes: Vec<ProbeBlock>,
    pub pairs: Vec<Pair>,
    /// Declarations such as `let @name = hash(N);`.
    pub maps: Vec<MapDecl>,
    /// Every use of a macro, which [`Span::expansion`] refers to.
    pub uses: Vec<MacroUse>,
}

/// `let @name = KIND(N);`, which declares the kind of map to use in the
/// kernel, and how many entries it can hold. The number is used instead of
/// `--map-entries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapDecl {
    /// `None` for the anonymous map `@`.
    pub name: Option<String>,
    pub kind: HashKind,
    pub entries: u32,
    pub span: Span,
}

/// The kinds of map that a script can declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    /// One value per key, shared by all CPUs. Used for assigned values.
    Hash,
    /// Like [`HashKind::Hash`], but when the map is full, it evicts the least
    /// recently used keys instead of refusing new ones.
    LruHash,
    /// One value per key on each CPU. Used for aggregates.
    PerCpuHash,
    /// Like [`HashKind::PerCpuHash`], but evicts keys in the same way as
    /// [`HashKind::LruHash`].
    PerCpuLruHash,
}

impl HashKind {
    pub const ALL: [HashKind; 4] = [
        HashKind::Hash,
        HashKind::LruHash,
        HashKind::PerCpuHash,
        HashKind::PerCpuLruHash,
    ];

    /// The name of the kind in a script.
    pub fn name(self) -> &'static str {
        match self {
            HashKind::Hash => "hash",
            HashKind::LruHash => "lruhash",
            HashKind::PerCpuHash => "percpuhash",
            HashKind::PerCpuLruHash => "percpulruhash",
        }
    }

    pub fn is_per_cpu(self) -> bool {
        matches!(self, HashKind::PerCpuHash | HashKind::PerCpuLruHash)
    }

    /// Whether a map of this kind evicts entries to make room when it is full.
    pub fn is_lru(self) -> bool {
        matches!(self, HashKind::LruHash | HashKind::PerCpuLruHash)
    }

    /// The per-CPU or shared version of this kind, which evicts entries if
    /// this kind does.
    pub fn with_per_cpu(self, per_cpu: bool) -> HashKind {
        match (self.is_lru(), per_cpu) {
            (false, false) => HashKind::Hash,
            (true, false) => HashKind::LruHash,
            (false, true) => HashKind::PerCpuHash,
            (true, true) => HashKind::PerCpuLruHash,
        }
    }
}

/// `pair NAME[KEYS] = START with { CAPTURES } -> END`: two probes that are
/// matched by a key, to measure the time between them. The key belongs either
/// to the pair, and is evaluated at both probes, or to each probe, as in
/// `pair NAME = START[K] -> END[K]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub name: String,
    /// Whether this is `pair nested NAME ...`. A key can then have several
    /// open starts, and each end matches the latest one.
    pub nested: bool,
    pub keys: Option<Vec<Expr>>,
    pub start: PairSide,
    pub end: PairSide,
    /// Values that are saved at the start, written as `NAME = expr` and read
    /// as `PAIR.NAME`.
    pub captures: Vec<(String, Expr)>,
    /// The position of the pair among all blocks and pairs, including those in
    /// imported files.
    pub order: u32,
    pub span: Span,
}

/// One side of a pair, with its own key if it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairSide {
    /// A single probe, or all the probes of a probe group.
    pub probes: Vec<Probe>,
    pub keys: Option<Vec<Expr>>,
    /// `/expr/`. Only the start can have one. A start for which it is false
    /// isn't recorded.
    pub predicate: Option<Expr>,
}

/// One or more probes that share a body and an optional predicate, as in
/// `kprobe:a, kprobe:b /pid == 1/ { ... }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeBlock {
    pub probes: Vec<Probe>,
    pub predicate: Option<Expr>,
    pub body: Block,
    /// The position of the block among all blocks and pairs, including those
    /// in imported files.
    pub order: u32,
    pub span: Span,
}

/// A probe such as `tracepoint:raw_syscalls:sys_enter`, split at its colons
/// into `["tracepoint", "raw_syscalls", "sys_enter"]`. `BEGIN` has one part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub parts: Vec<String>,
    pub span: Span,
}

/// The short names of probe kinds and the kinds they stand for. For example,
/// `k:vfs_read` means `kprobe:vfs_read`. The parser replaces them, so the
/// checker and the plan shown by `check` only have full names.
pub const PROBE_SHORT_NAMES: [(&str, &str); 14] = [
    ("k", "kprobe"),
    ("kr", "kretprobe"),
    ("f", "fentry"),
    ("fr", "fexit"),
    ("t", "tracepoint"),
    ("rt", "rawtracepoint"),
    ("u", "uprobe"),
    ("ur", "uretprobe"),
    ("U", "usdt"),
    ("p", "profile"),
    ("i", "interval"),
    ("s", "software"),
    ("h", "hardware"),
    ("it", "iter"),
];

/// The full name of a probe kind. If `kind` isn't a short name, it is returned
/// unchanged.
pub fn probe_kind(kind: &str) -> &str {
    PROBE_SHORT_NAMES
        .iter()
        .find(|(short, _)| *short == kind)
        .map_or(kind, |(_, full)| full)
}

/// Statements between `{` and `}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stmt {
    pub kind: StmtKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StmtKind {
    /// An expression that is run for its effect, such as `printf(...)`.
    Expr(Expr),
    /// `target = value`, or a compound assignment such as `target += value`.
    Assign {
        target: Place,
        op: AssignOp,
        value: Expr,
    },
    /// `if (cond) { ... } else { ... }`. For `else if`, `otherwise` contains a
    /// single `If`.
    If {
        cond: Expr,
        then: Block,
        otherwise: Option<Block>,
    },
    /// `for $var in start..end { ... }`, which runs the body once for each
    /// value from `start` up to but not including `end`.
    For {
        var: String,
        start: Expr,
        end: Expr,
        body: Block,
    },
    /// `for ($key, ..., $value) in @map { ... }`, which runs the body once for
    /// each entry. There is a variable for each part of the key, and one for
    /// the value.
    ForMap {
        vars: Vec<(String, Span)>,
        map: Option<String>,
        map_span: Span,
        body: Block,
    },
    /// `break`: leaves the innermost `for` loop.
    Break,
    /// `continue`: skips to the next pass of the innermost `for` loop.
    Continue,
    /// `return`: leaves the probe block, or a pair's `NAME:end` block.
    Return,
    /// Records the start of pair number `pair`. The type checker creates this
    /// for the pair's start probe. Scripts can't write it.
    PairStart { pair: usize },
    /// Ends pair number `pair`, then runs its `NAME:end` handlers. The type
    /// checker creates this for the pair's end probe.
    PairEnd {
        pair: usize,
        handlers: Vec<ProbeBlock>,
    },
}

/// The type that a cast converts to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CastType {
    /// A sized integer, such as `u8` or `int32`.
    Int { size: u32, signed: bool },
    /// A pointer to a kernel struct, `struct NAME *`.
    Struct(String),
}

impl CastType {
    /// The integer type with a name such as `u32`, `s8`, `int16` or `uint64`.
    pub fn int(name: &str) -> Option<CastType> {
        let (signed, bits) = if let Some(bits) = name.strip_prefix("uint") {
            (false, bits)
        } else if let Some(bits) = name.strip_prefix("int") {
            (true, bits)
        } else if let Some(bits) = name.strip_prefix('u') {
            (false, bits)
        } else {
            (true, name.strip_prefix('s')?)
        };
        let size = match bits {
            "8" => 1,
            "16" => 2,
            "32" => 4,
            "64" => 8,
            _ => return None,
        };
        Some(CastType::Int { size, signed })
    }
}

/// Something that can be assigned to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// `@name[keys]`. `name` is `None` for the anonymous map `@`, and `keys`
    /// is empty when there are no brackets.
    Map {
        name: Option<String>,
        keys: Vec<Expr>,
        span: Span,
    },
    /// `$name`
    Var { name: String, span: Span },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Assign,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Shl,
    Shr,
    BitAnd,
    BitOr,
    BitXor,
}

impl AssignOp {
    /// The operator of a compound assignment, such as `+` for `+=`, or `None`
    /// for a plain `=`.
    pub fn binary(self) -> Option<BinaryOp> {
        Some(match self {
            AssignOp::Assign => return None,
            AssignOp::Add => BinaryOp::Add,
            AssignOp::Sub => BinaryOp::Sub,
            AssignOp::Mul => BinaryOp::Mul,
            AssignOp::Div => BinaryOp::Div,
            AssignOp::Mod => BinaryOp::Mod,
            AssignOp::Shl => BinaryOp::Shl,
            AssignOp::Shr => BinaryOp::Shr,
            AssignOp::BitAnd => BinaryOp::BitAnd,
            AssignOp::BitOr => BinaryOp::BitOr,
            AssignOp::BitXor => BinaryOp::BitXor,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

/// The start of the names of maps that hold `self->name` variables. See
/// [`is_thread_map`].
pub const THREAD_PREFIX: &str = "self->";

/// Whether a map holds a `self->name` variable, which has one value per
/// thread, rather than being a map named in the script.
pub fn is_thread_map(name: &Option<String>) -> bool {
    name.as_deref()
        .is_some_and(|n| n.starts_with(THREAD_PREFIX))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind {
    Int(u64),
    Str(String),
    /// A bare name such as `pid` or `comm`. The type checker resolves it.
    Ident(String),
    /// `$name`
    Var(String),
    /// `@name[keys]`, read as a value. See [`Place::Map`].
    Map {
        name: Option<String>,
        keys: Vec<Expr>,
    },
    /// `name(args)`, such as `count()` or `printf("%d\n", pid)`.
    Call {
        name: String,
        args: Vec<Expr>,
    },
    /// `base.field`, such as `args.fd`, or `base->field` if `arrow`.
    Field {
        base: Box<Expr>,
        field: String,
        arrow: bool,
    },
    /// `base[index]`: an element of an array, or an access through a pointer.
    /// There can be more than one index in `name[key, ...]`, which is an open
    /// start of a pair.
    Index {
        base: Box<Expr>,
        index: Vec<Expr>,
    },
    Unary {
        op: UnaryOp,
        operand: Box<Expr>,
    },
    /// `(u32)x` or `(struct file *)x`.
    Cast {
        to: CastType,
        operand: Box<Expr>,
    },
    /// `(a, b, ...)`: a tuple of two or more values.
    Tuple(Vec<Expr>),
    /// `tuple.N`: element `N` of a tuple, from 0.
    TupleElement {
        base: Box<Expr>,
        index: u64,
    },
    /// `cond ? then : otherwise`.
    Cond {
        cond: Box<Expr>,
        then: Box<Expr>,
        otherwise: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    /// `struct NAME`, as an argument of `sizeof()` and `offsetof()`.
    StructType(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    /// `-x`
    Neg,
    /// `!x`
    Not,
    /// `~x`
    BitNot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Mul,
    Div,
    Mod,
    Add,
    Sub,
    Shl,
    Shr,
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
    BitAnd,
    BitXor,
    BitOr,
    And,
    Or,
}

impl BinaryOp {
    /// `<`, `<=`, `>`, `>=`, `==` and `!=`.
    pub fn is_comparison(self) -> bool {
        matches!(
            self,
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge | BinaryOp::Eq | BinaryOp::Ne
        )
    }

    /// The operator as written in a script, for error messages.
    pub fn as_str(self) -> &'static str {
        match self {
            BinaryOp::Mul => "*",
            BinaryOp::Div => "/",
            BinaryOp::Mod => "%",
            BinaryOp::Add => "+",
            BinaryOp::Sub => "-",
            BinaryOp::Shl => "<<",
            BinaryOp::Shr => ">>",
            BinaryOp::Lt => "<",
            BinaryOp::Le => "<=",
            BinaryOp::Gt => ">",
            BinaryOp::Ge => ">=",
            BinaryOp::Eq => "==",
            BinaryOp::Ne => "!=",
            BinaryOp::BitAnd => "&",
            BinaryOp::BitXor => "^",
            BinaryOp::BitOr => "|",
            BinaryOp::And => "&&",
            BinaryOp::Or => "||",
        }
    }
}
