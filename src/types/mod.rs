//! Checks a parsed script against the language and the target host, and
//! produces a typed tree for the IR stage.
//!
//! It only accepts what the compiler can generate code for. Features planned
//! for later get an "isn't supported yet" error rather than "unknown", so a
//! user can tell a typo from a missing feature.

pub mod target;

use crate::format;
use crate::syntax::ast::{self, AssignOp, BinaryOp, ExprKind, Place, StmtKind, UnaryOp};
use crate::syntax::diagnostic::{Code, Diagnostic};
use crate::syntax::span::{Source, Span};
use target::{Lookup, Target, is_tracefs_name};

/// A checked script, ready to be lowered to IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedScript {
    pub blocks: Vec<TypedBlock>,
    /// Every map the script uses. [`MapId`] indexes into this.
    pub maps: Vec<MapInfo>,
    /// Every `printf` format. [`TypedStmt::Printf`] indexes into this.
    pub formats: Vec<FormatInfo>,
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
}

impl BlockKind {
    pub fn in_userspace(self) -> bool {
        self != BlockKind::Probe
    }
}

/// Where a block's program gets attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachPoint {
    Tracepoint {
        category: String,
        name: String,
        span: Span,
    },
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    /// A 64-bit integer. Its signedness decides how it compares, divides,
    /// shifts right and prints.
    Int { signed: bool },
    /// A NUL-padded string of exactly `len` bytes, such as `comm`.
    Str { len: usize },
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
        }
    }

    /// A description for error messages, such as "an integer".
    pub fn describe(self) -> String {
        match self {
            Type::Int { .. } => "an integer".to_string(),
            Type::Str { len } => format!("a string of up to {len} bytes"),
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
    /// `@map[keys] = count()`
    Count {
        map: MapId,
        keys: Vec<TypedExpr>,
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
    /// `print(@map)`: print the map now. Userspace only, for now.
    Print { map: MapId, span: Span },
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
    Builtin(Builtin),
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
}

/// The length of `comm`, the kernel's `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;

const BUILTINS: [(&str, Builtin, Type); 3] = [
    ("pid", Builtin::Pid, Type::U64),
    ("tid", Builtin::Tid, Type::U64),
    ("comm", Builtin::Comm, Type::Str { len: COMM_LEN }),
];

// Names we plan to support, so they get "isn't supported yet" instead of
// "unknown".
const LATER_BUILTINS: [&str; 10] = [
    "uid", "gid", "nsecs", "cpu", "args", "retval", "probe", "func", "kstack", "ustack",
];
const LATER_FUNCTIONS: [&str; 7] = ["sum", "min", "max", "avg", "hist", "str", "delete"];
const LATER_PROBES: [&str; 5] = ["interval", "kprobe", "kretprobe", "fentry", "fexit"];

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
    let mut checker = Checker {
        source,
        target,
        maps: Vec::new(),
        formats: Vec::new(),
        warnings: Vec::new(),
        context: BlockKind::Probe,
    };
    // Check the kernel blocks first, so `print(@m)` in `BEGIN` can refer to
    // a map that a later probe creates.
    let mut blocks: Vec<Option<TypedBlock>> = vec![None; script.probes.len()];
    for userspace in [false, true] {
        for (index, block) in script.probes.iter().enumerate() {
            if block_kind(block).in_userspace() == userspace {
                blocks[index] = Some(checker.block(block)?);
            }
        }
    }
    let blocks = blocks.into_iter().map(Option::unwrap).collect();
    Ok(Checked {
        script: TypedScript {
            blocks,
            maps: checker.maps,
            formats: checker.formats,
        },
        warnings: checker.warnings,
    })
}

struct Checker<'a> {
    source: &'a Source,
    target: &'a dyn Target,
    maps: Vec<MapInfo>,
    formats: Vec<FormatInfo>,
    warnings: Vec<Diagnostic>,
    // The kind of block being checked.
    context: BlockKind,
}

// `BEGIN` or `END` alone makes a userspace block. Mixing them with other
// probes is an error the checker reports.
fn block_kind(block: &ast::ProbeBlock) -> BlockKind {
    match block.probes[0].parts.as_slice() {
        [name] if name == "BEGIN" => BlockKind::Begin,
        [name] if name == "END" => BlockKind::End,
        _ => BlockKind::Probe,
    }
}

impl Checker<'_> {
    fn block(&mut self, block: &ast::ProbeBlock) -> Result<TypedBlock, Diagnostic> {
        let kind = block_kind(block);
        self.context = kind;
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
            block
                .probes
                .iter()
                .map(|probe| self.probe(probe))
                .collect::<Result<_, _>>()?
        };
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
            span: block.span,
        })
    }

    fn probe(&mut self, probe: &ast::Probe) -> Result<AttachPoint, Diagnostic> {
        // Probe text is limited to ASCII letters, digits and a few symbols by
        // the lexer, so it's safe to quote in messages.
        let spec = probe.parts.join(":");
        let kind = probe.parts[0].as_str();
        if kind == "BEGIN" || kind == "END" {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{kind}` must be the only probe in its block"),
            ));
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
                .with_note("this version supports tracepoint, BEGIN and END probes"));
        }

        let [_, category, name] = probe.parts.as_slice() else {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid tracepoint"),
            )
            .with_note("a tracepoint looks like tracepoint:CATEGORY:NAME"));
        };
        for part in [category, name] {
            if part.contains(['*', '?']) {
                return Err(Diagnostic::new(
                    Code::UnsupportedProbe,
                    probe.span,
                    "wildcards in probes aren't supported yet",
                ));
            }
            if !is_tracefs_name(part) {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    probe.span,
                    format!("`{spec}` isn't a valid tracepoint"),
                )
                .with_note("tracepoint names only use letters, digits and `_`"));
            }
        }

        match self.target.tracepoint(category, name) {
            Lookup::Found => {}
            Lookup::Missing => {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!("tracepoint `{category}:{name}` doesn't exist on this host"),
                ));
            }
            Lookup::Unknown(reason) => self.warnings.push(Diagnostic::warning(
                Code::ProbeUnverified,
                probe.span,
                format!("couldn't check that tracepoint `{category}:{name}` exists: {reason}"),
            )),
        }
        Ok(AttachPoint::Tracepoint {
            category: category.clone(),
            name: name.clone(),
            span: probe.span,
        })
    }

    fn stmt(&mut self, stmt: &ast::Stmt) -> Result<TypedStmt, Diagnostic> {
        let (target, op, value) = match &stmt.kind {
            StmtKind::Assign { target, op, value } => (target, op, value),
            StmtKind::Expr(expr) => {
                if let ExprKind::Call { name, args } = &expr.kind {
                    match name.as_str() {
                        "printf" => return self.printf(args, stmt.span),
                        "print" | "clear" => return self.map_action(name, args, stmt.span),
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
                    if name == "count" {
                        return Err(count_outside_assignment(expr.span));
                    }
                    if LATER_FUNCTIONS.contains(&name.as_str()) {
                        return Err(unsupported(
                            expr.span,
                            format!("`{name}()` isn't supported yet"),
                        ));
                    }
                }
                return Err(Diagnostic::new(
                    Code::Unsupported,
                    stmt.span,
                    "this statement does nothing: use it in a map key, a predicate or `printf`",
                ));
            }
        };

        let Place::Map { name, keys, span } = target else {
            return Err(unsupported(
                target.span(),
                "scratch variables like `$x` aren't supported yet",
            ));
        };
        if *op != AssignOp::Assign {
            return Err(unsupported(
                stmt.span,
                "compound assignment such as `+=` isn't supported yet",
            ));
        }
        match &value.kind {
            ExprKind::Call { name, args } if name == "count" => {
                if let Some(arg) = args.first() {
                    return Err(Diagnostic::new(
                        Code::WrongArgCount,
                        arg.span.to(args[args.len() - 1].span),
                        "`count()` takes no arguments",
                    ));
                }
            }
            ExprKind::Call { name, .. } if LATER_FUNCTIONS.contains(&name.as_str()) => {
                return Err(unsupported(
                    value.span,
                    format!("`{name}()` isn't supported yet"),
                ));
            }
            _ => {
                return Err(Diagnostic::new(
                    Code::Unsupported,
                    value.span,
                    "maps can only hold `count()` so far",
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
        let map = self.map(name, &keys, *span)?;
        Ok(TypedStmt::Count {
            map,
            keys,
            span: stmt.span,
        })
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
                format!("`{action}()` can only be used in BEGIN and END blocks so far"),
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

    // Finds the map called `name`, or adds it. A map's key types are fixed by
    // its first use, and every later use must match, except that an integer
    // part becomes signed if any use of it is signed.
    fn map(
        &mut self,
        name: &Option<String>,
        keys: &[TypedExpr],
        span: Span,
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
            self.maps[index].key = unified;
            return Ok(MapId(index));
        }
        self.maps.push(MapInfo {
            name: name.clone(),
            key,
            value: MapValue::Count,
            span,
        });
        Ok(MapId(self.maps.len() - 1))
    }

    fn int_expr(&mut self, expr: &ast::Expr, what: &str) -> Result<TypedExpr, Diagnostic> {
        let typed = self.expr(expr)?;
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
                    .with_note("the builtins are pid, tid and comm"));
                };
                if self.context.in_userspace() {
                    return Err(Diagnostic::new(
                        Code::Unsupported,
                        expr.span,
                        format!(
                            "`{name}` describes the traced event, so BEGIN and END blocks don't have it"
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
                let lhs = self.int_expr(lhs, &what)?;
                let rhs = self.int_expr(rhs, &what)?;
                let ty = binary_type(*op, lhs.ty, rhs.ty);
                (
                    TypedExprKind::Binary {
                        op: *op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    ty,
                )
            }
            ExprKind::Call { name, .. } if name == "count" => {
                return Err(count_outside_assignment(expr.span));
            }
            ExprKind::Call { name, .. } if LATER_FUNCTIONS.contains(&name.as_str()) => {
                return Err(unsupported(
                    expr.span,
                    format!("`{name}()` isn't supported yet"),
                ));
            }
            ExprKind::Call { name, .. } => {
                return Err(Diagnostic::new(
                    Code::UnknownFunction,
                    expr.span,
                    format!("unknown function `{name}()`"),
                ));
            }
            ExprKind::Str(_) => {
                return Err(unsupported(
                    expr.span,
                    "string literals aren't supported yet",
                ));
            }
            ExprKind::Var(_) => {
                return Err(unsupported(
                    expr.span,
                    "scratch variables like `$x` aren't supported yet",
                ));
            }
            ExprKind::Map { .. } => {
                return Err(unsupported(
                    expr.span,
                    "reading a map's value isn't supported yet",
                ));
            }
            ExprKind::Field { .. } => {
                return Err(unsupported(
                    expr.span,
                    "field access such as `args.fd` isn't supported yet",
                ));
            }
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
/// builtins, so it panics on one.
pub fn evaluate(expr: &TypedExpr) -> u64 {
    match &expr.kind {
        TypedExprKind::Int(value) => *value,
        TypedExprKind::Builtin(builtin) => {
            panic!("{builtin:?} can't be evaluated in userspace")
        }
        TypedExprKind::Unary { op, operand } => {
            let value = evaluate(operand);
            match op {
                UnaryOp::Neg => value.wrapping_neg(),
                UnaryOp::BitNot => !value,
                UnaryOp::Not => u64::from(value == 0),
            }
        }
        TypedExprKind::Binary { op, lhs, rhs } => {
            // `&&` and `||` skip the right side when the left decides.
            match op {
                BinaryOp::And => return u64::from(evaluate(lhs) != 0 && evaluate(rhs) != 0),
                BinaryOp::Or => return u64::from(evaluate(lhs) != 0 || evaluate(rhs) != 0),
                _ => {}
            }
            let (a, b) = (evaluate(lhs), evaluate(rhs));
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

fn count_outside_assignment(span: Span) -> Diagnostic {
    Diagnostic::new(
        Code::Unsupported,
        span,
        "`count()` can only be assigned to a map, as in `@[comm] = count()`",
    )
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
    }

    impl FakeTarget {
        fn new() -> FakeTarget {
            FakeTarget {
                tracepoints: vec![("raw_syscalls", "sys_enter"), ("sched", "sched_switch")],
                unknown: false,
                lookups: RefCell::new(Vec::new()),
            }
        }
    }

    impl Target for FakeTarget {
        fn tracepoint(&self, category: &str, name: &str) -> Lookup {
            self.lookups.borrow_mut().push(format!("{category}:{name}"));
            if self.unknown {
                Lookup::Unknown("permission denied".to_string())
            } else if self.tracepoints.contains(&(category, name)) {
                Lookup::Found
            } else {
                Lookup::Missing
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
        let [TypedStmt::Count { map, keys, .. }] = block.stmts.as_slice() else {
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
        let TypedStmt::Count { map, .. } = &script.blocks[1].stmts[0] else {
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

    #[test]
    fn rejects_bad_probes_before_touching_the_target() {
        let target = FakeTarget::new();
        for (text, code) in [
            ("tracepoint:..:x { }", Code::InvalidProbe),
            ("tracepoint:a:b:c { }", Code::InvalidProbe),
            ("tracepoint:raw_syscalls { }", Code::InvalidProbe),
            ("tracepoint:raw_syscalls:sys_* { }", Code::UnsupportedProbe),
            ("kprobe:vfs_read { }", Code::UnsupportedProbe),
            ("interval:s:1 { }", Code::UnsupportedProbe),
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
            "each side of `==` must be an integer, but this is a string of up to 16 bytes"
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
            assert_eq!(evaluate(&args[0]) as i64, expected, "{expr}");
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
                "BEGIN and END blocks don't have it",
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
                "only be used in BEGIN and END",
            ),
        ] {
            let err = check_err(text);
            assert_eq!(err.code, code, "{text}");
            assert!(err.message.contains(message), "{text}: {}", err.message);
        }
    }

    #[test]
    fn tells_unknown_names_from_later_features() {
        for (body, code, message) in [
            ("@[foo] = count()", Code::UnknownName, "unknown name `foo`"),
            (
                "@[nsecs] = count()",
                Code::Unsupported,
                "`nsecs` isn't supported yet",
            ),
            (
                "@[f()] = count()",
                Code::UnknownFunction,
                "unknown function `f()`",
            ),
            (
                "@ = hist(pid)",
                Code::Unsupported,
                "`hist()` isn't supported yet",
            ),
            ("str(1)", Code::Unsupported, "`str()` isn't supported yet"),
            (
                "$x = count()",
                Code::Unsupported,
                "scratch variables like `$x` aren't supported yet",
            ),
            (
                "@[\"a\"] = count()",
                Code::Unsupported,
                "string literals aren't supported yet",
            ),
            (
                "@ = 1",
                Code::Unsupported,
                "maps can only hold `count()` so far",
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
