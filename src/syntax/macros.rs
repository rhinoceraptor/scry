//! `macro name($x, e, @m) { ... }`: what the parser keeps of a macro, and
//! the copy of its body that each use becomes.
//!
//! Expansion works on the syntax tree, so the type checker only sees what a
//! macro stands for. Each use gives the spans it copies a number, which
//! leads from an error in the copy back to where the macro was used.

use std::collections::HashMap;

use super::ast::*;
use super::diagnostic::Diagnostic;
use super::span::{Source, Span};

/// A declared macro.
pub struct Macro {
    pub params: Vec<Param>,
    pub body: Vec<Stmt>,
    /// The last expression, if no `;` follows it: what a use stands for in
    /// an expression.
    pub value: Option<Expr>,
    /// How many syntax tree nodes the body and value have.
    pub size: usize,
    /// How many levels of blocks the body has inside it.
    pub nesting: usize,
    pub span: Span,
}

/// A macro's parameter, by how it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Param {
    /// `$x`: the caller's variable, which the macro can set.
    Var(String),
    /// `x`: an expression, evaluated each time the macro mentions it.
    Expr(String),
    /// `@m`: a map.
    Map(String),
}

impl Param {
    /// The parameter as written.
    pub fn shown(&self) -> String {
        match self {
            Param::Var(name) => format!("${name}"),
            Param::Expr(name) => name.clone(),
            Param::Map(name) => format!("@{name}"),
        }
    }

    pub fn wants(&self) -> &'static str {
        match self {
            Param::Var(_) => "a variable such as `$x`",
            Param::Expr(_) => "an expression",
            Param::Map(_) => "a map such as `@name`, without a key",
        }
    }
}

/// One use of a macro. [`Span::expansion`] counts these from 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroUse {
    pub name: String,
    /// The use, which may itself be in another macro's copy.
    pub span: Span,
    /// The name in the macro's declaration.
    pub declared: Span,
}

/// Adds where the macro was used to an error in its text, and where it is
/// declared to one about the use as a whole.
pub fn explain(uses: &[MacroUse], source: &Source, mut diagnostic: Diagnostic) -> Diagnostic {
    /// A chain of macros can be as long as the script.
    const MOST_SHOWN: usize = 8;
    let line = |span: Span| source.line_col(span.start).0;
    if let Some(used) = uses.iter().find(|u| u.span == diagnostic.span) {
        diagnostic = diagnostic.with_note(format!(
            "`{}` is a macro declared on line {}",
            used.name,
            line(used.declared)
        ));
    }
    let mut span = diagnostic.span;
    for _ in 0..MOST_SHOWN {
        let Some(used) = (span.expansion as usize)
            .checked_sub(1)
            .and_then(|i| uses.get(i))
        else {
            break;
        };
        diagnostic = diagnostic.with_note(format!(
            "in macro `{}`, used on line {}",
            used.name,
            line(used.span)
        ));
        span = used.span;
    }
    diagnostic
}

/// The argument for each parameter of a use.
#[derive(Default)]
pub struct Args {
    pub vars: HashMap<String, String>,
    /// With each expression's size.
    pub exprs: HashMap<String, (Expr, usize)>,
    pub maps: HashMap<String, Option<String>>,
}

/// Turns a copy of a macro's body into what one use of it does.
pub struct Expansion<'a> {
    pub args: Args,
    /// The number of this use.
    pub number: u32,
    pub uses: &'a mut Vec<MacroUse>,
    /// The numbers uses inside the body have in this copy.
    pub inner: HashMap<u32, u32>,
    /// Names given to the macro's own variables in this copy.
    pub locals: HashMap<String, String>,
    /// How many variables all copies have named so far.
    pub named: &'a mut usize,
    /// How many nodes the arguments may still add.
    pub room: usize,
}

/// The arguments added more nodes than there was room for.
#[derive(Debug)]
pub struct TooLarge;

impl Expansion<'_> {
    pub fn stmts(&mut self, stmts: &mut [Stmt]) -> Result<(), TooLarge> {
        for stmt in stmts {
            self.span(&mut stmt.span);
            match &mut stmt.kind {
                StmtKind::Expr(expr) => self.expr(expr)?,
                StmtKind::Assign { target, value, .. } => {
                    match target {
                        Place::Map { name, keys, span } => {
                            self.span(span);
                            self.map(name);
                            self.exprs(keys)?;
                        }
                        Place::Var { name, span } => {
                            self.span(span);
                            self.var(name);
                        }
                    }
                    self.expr(value)?;
                }
                StmtKind::If {
                    cond,
                    then,
                    otherwise,
                } => {
                    self.expr(cond)?;
                    self.block(then)?;
                    if let Some(otherwise) = otherwise {
                        self.block(otherwise)?;
                    }
                }
                StmtKind::For {
                    var,
                    start,
                    end,
                    body,
                } => {
                    self.var(var);
                    self.expr(start)?;
                    self.expr(end)?;
                    self.block(body)?;
                }
                StmtKind::ForMap {
                    vars,
                    map,
                    map_span,
                    body,
                } => {
                    for (var, span) in vars {
                        self.span(span);
                        self.var(var);
                    }
                    self.span(map_span);
                    self.map(map);
                    self.block(body)?;
                }
                StmtKind::Break | StmtKind::Continue | StmtKind::Return => {}
                StmtKind::PairStart { .. } | StmtKind::PairEnd { .. } => {
                    unreachable!("made by the type checker")
                }
            }
        }
        Ok(())
    }

    fn block(&mut self, block: &mut Block) -> Result<(), TooLarge> {
        self.span(&mut block.span);
        self.stmts(&mut block.stmts)
    }

    fn exprs(&mut self, exprs: &mut [Expr]) -> Result<(), TooLarge> {
        exprs.iter_mut().try_for_each(|expr| self.expr(expr))
    }

    pub fn expr(&mut self, expr: &mut Expr) -> Result<(), TooLarge> {
        if let ExprKind::Ident(name) = &expr.kind
            && let Some((arg, size)) = self.args.exprs.get(name)
        {
            self.room = self.room.checked_sub(*size).ok_or(TooLarge)?;
            *expr = arg.clone();
            return Ok(());
        }
        self.span(&mut expr.span);
        match &mut expr.kind {
            ExprKind::Var(name) => self.var(name),
            ExprKind::Map { name, .. } => self.map(name),
            _ => {}
        }
        children_mut(expr)
            .into_iter()
            .try_for_each(|child| self.expr(child))
    }

    fn map(&self, name: &mut Option<String>) {
        if let Some(arg) = name.as_ref().and_then(|name| self.args.maps.get(name)) {
            *name = arg.clone();
        }
    }

    // A variable is the caller's if it is a parameter, and otherwise the
    // copy's own: `#` can't be in a name, so it can't clash.
    fn var(&mut self, name: &mut String) {
        if is_script_arg(name) {
            return;
        }
        if let Some(arg) = self.args.vars.get(name) {
            name.clone_from(arg);
            return;
        }
        let named = &mut self.named;
        let own = self.locals.entry(name.clone()).or_insert_with(|| {
            **named += 1;
            format!("{}#{named}", shown_var(name))
        });
        name.clone_from(own);
    }

    // Marks a span as this copy's. One already marked is from a macro this
    // one uses, whose use is copied too.
    fn span(&mut self, span: &mut Span) {
        span.expansion = self.copied(span.expansion);
    }

    fn copied(&mut self, expansion: u32) -> u32 {
        if expansion == 0 {
            return self.number;
        }
        if let Some(&copied) = self.inner.get(&expansion) {
            return copied;
        }
        let mut used = self.uses[expansion as usize - 1].clone();
        used.span.expansion = self.copied(used.span.expansion);
        self.uses.push(used);
        let copied = self.uses.len() as u32;
        self.inner.insert(expansion, copied);
        copied
    }
}

/// Whether `$name` is a script argument, such as `$1`, or `$#`.
pub fn is_script_arg(name: &str) -> bool {
    name == "#" || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
}

/// A variable's name as the script has it, without what sets a macro's own
/// variables apart.
pub fn shown_var(name: &str) -> &str {
    match name.find('#') {
        // `$#`, the number of script arguments.
        None | Some(0) => name,
        Some(end) => &name[..end],
    }
}

/// How many nodes a list of statements has, and how many levels of blocks
/// it has inside it.
pub fn measure(stmts: &[Stmt]) -> (usize, usize) {
    let (mut size, mut nesting) = (0, 0);
    for stmt in stmts {
        size += 1 + stmt_exprs(stmt).into_iter().map(expr_size).sum::<usize>();
        for block in stmt_blocks(stmt) {
            let (inner, levels) = measure(&block.stmts);
            size += inner;
            nesting = nesting.max(levels + 1);
        }
    }
    (size, nesting)
}

/// Every expression in `stmts`, blocks included, without those inside
/// other expressions.
pub fn all_exprs(stmts: &[Stmt]) -> Vec<&Expr> {
    let mut all = Vec::new();
    for stmt in stmts {
        all.extend(stmt_exprs(stmt));
        for block in stmt_blocks(stmt) {
            all.extend(all_exprs(&block.stmts));
        }
    }
    all
}

fn stmt_blocks(stmt: &Stmt) -> Vec<&Block> {
    match &stmt.kind {
        StmtKind::If {
            then, otherwise, ..
        } => std::iter::once(then).chain(otherwise).collect(),
        StmtKind::For { body, .. } | StmtKind::ForMap { body, .. } => vec![body],
        _ => Vec::new(),
    }
}

fn stmt_exprs(stmt: &Stmt) -> Vec<&Expr> {
    match &stmt.kind {
        StmtKind::Expr(expr) => vec![expr],
        StmtKind::Assign { target, value, .. } => {
            let keys = match target {
                Place::Map { keys, .. } => keys.as_slice(),
                Place::Var { .. } => &[],
            };
            keys.iter().chain([value]).collect()
        }
        StmtKind::If { cond, .. } => vec![cond],
        StmtKind::For { start, end, .. } => vec![start, end],
        _ => Vec::new(),
    }
}

/// How many nodes an expression has, without recursing.
pub fn expr_size(expr: &Expr) -> usize {
    let mut size = 0;
    let mut stack = vec![expr];
    while let Some(expr) = stack.pop() {
        size += 1;
        stack.extend(children(expr));
    }
    size
}

/// The expressions directly inside one.
pub fn children(expr: &Expr) -> Vec<&Expr> {
    match &expr.kind {
        ExprKind::Int(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::Var(_)
        | ExprKind::StructType(_) => Vec::new(),
        ExprKind::Map { keys: list, .. }
        | ExprKind::Call { args: list, .. }
        | ExprKind::Tuple(list) => list.iter().collect(),
        ExprKind::Field { base, .. } | ExprKind::TupleElement { base, .. } => vec![base],
        ExprKind::Index { base, index } => std::iter::once(&**base).chain(index).collect(),
        ExprKind::Unary { operand, .. } | ExprKind::Cast { operand, .. } => vec![operand],
        ExprKind::Cond {
            cond,
            then,
            otherwise,
        } => vec![cond, then, otherwise],
        ExprKind::Binary { lhs, rhs, .. } => vec![lhs, rhs],
    }
}

fn children_mut(expr: &mut Expr) -> Vec<&mut Expr> {
    match &mut expr.kind {
        ExprKind::Int(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::Var(_)
        | ExprKind::StructType(_) => Vec::new(),
        ExprKind::Map { keys: list, .. }
        | ExprKind::Call { args: list, .. }
        | ExprKind::Tuple(list) => list.iter_mut().collect(),
        ExprKind::Field { base, .. } | ExprKind::TupleElement { base, .. } => vec![base],
        ExprKind::Index { base, index } => std::iter::once(&mut **base).chain(index).collect(),
        ExprKind::Unary { operand, .. } | ExprKind::Cast { operand, .. } => vec![operand],
        ExprKind::Cond {
            cond,
            then,
            otherwise,
        } => vec![cond, then, otherwise],
        ExprKind::Binary { lhs, rhs, .. } => vec![lhs, rhs],
    }
}
