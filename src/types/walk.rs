//! Walks through typed statements and expressions, and what a statement always
//! does.

use super::*;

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

/// Calls `f` on every expression in `stmts` and `predicate`. An expression
/// comes before the ones inside it.
pub fn visit_exprs(
    stmts: &[TypedStmt],
    predicate: Option<&TypedExpr>,
    f: &mut dyn FnMut(&TypedExpr),
) {
    fn walk(expr: &TypedExpr, f: &mut dyn FnMut(&TypedExpr)) {
        f(expr);
        for child in children(expr) {
            walk(child, f);
        }
    }
    if let Some(predicate) = predicate {
        walk(predicate, f);
    }
    for stmt in all_stmts(stmts) {
        for expr in own_exprs(stmt) {
            walk(expr, f);
        }
    }
}

// Returns the expressions of `stmt`, without those of the statements inside
// it. The predicates of a pair's handlers are included.
fn own_exprs(stmt: &TypedStmt) -> Vec<&TypedExpr> {
    match stmt {
        TypedStmt::Update { keys, value, .. } => keys.iter().chain(value).collect(),
        TypedStmt::Delete { keys, .. } => keys.iter().collect(),
        TypedStmt::If { cond, .. } => vec![cond],
        TypedStmt::Let { value, .. } => vec![value],
        TypedStmt::Loop { counter, .. } => match counter {
            Some(counter) => vec![&counter.start, &counter.end],
            None => Vec::new(),
        },
        TypedStmt::Printf { args, .. } => args.iter().collect(),
        TypedStmt::PairStart { keys, captures, .. } => keys.iter().chain(captures).collect(),
        TypedStmt::PairEnd { keys, handlers, .. } => {
            let predicates = handlers.iter().filter_map(|h| h.predicate.as_ref());
            keys.iter().chain(predicates).collect()
        }
        TypedStmt::Pass { .. }
        | TypedStmt::MapLoop { .. }
        | TypedStmt::Exit { .. }
        | TypedStmt::Break { .. }
        | TypedStmt::Continue { .. }
        | TypedStmt::Return { .. }
        | TypedStmt::Print { .. }
        | TypedStmt::PrintOpen { .. }
        | TypedStmt::Clear { .. }
        | TypedStmt::Normalize { .. }
        | TypedStmt::Printa { .. } => Vec::new(),
    }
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

// Calls `f` on every expression in a block, which can change it. An expression
// comes before the ones inside it.
pub(super) fn for_each_expr(block: &mut TypedBlock, f: &mut dyn FnMut(&mut TypedExpr)) {
    if let Some(predicate) = &mut block.predicate {
        map_expr(predicate, f);
    }
    map_exprs(&mut block.stmts, f);
}

fn map_expr(expr: &mut TypedExpr, f: &mut dyn FnMut(&mut TypedExpr)) {
    f(expr);
    for child in children_mut(expr) {
        map_expr(child, f);
    }
}

/// Like [`visit_exprs`], but `f` can change the expressions. The runtime uses
/// this to put the time into userspace blocks.
pub fn map_exprs(stmts: &mut [TypedStmt], f: &mut dyn FnMut(&mut TypedExpr)) {
    for stmt in stmts {
        match stmt {
            TypedStmt::Update { keys, value, .. } => {
                keys.iter_mut().chain(value).for_each(|e| map_expr(e, f));
            }
            TypedStmt::Delete { keys, .. } => keys.iter_mut().for_each(|e| map_expr(e, f)),
            TypedStmt::If {
                cond,
                then,
                otherwise,
                ..
            } => {
                map_expr(cond, f);
                map_exprs(then, f);
                map_exprs(otherwise, f);
            }
            TypedStmt::Let { value, .. } => map_expr(value, f),
            TypedStmt::Loop { counter, body, .. } => {
                if let Some(counter) = counter {
                    map_expr(&mut counter.start, f);
                    map_expr(&mut counter.end, f);
                }
                map_exprs(body, f);
            }
            TypedStmt::Printf { args, .. } => args.iter_mut().for_each(|e| map_expr(e, f)),
            TypedStmt::PairStart { keys, captures, .. } => {
                keys.iter_mut().chain(captures).for_each(|e| map_expr(e, f));
            }
            TypedStmt::PairEnd { keys, handlers, .. } => {
                keys.iter_mut().for_each(|e| map_expr(e, f));
                for handler in handlers {
                    if let Some(predicate) = &mut handler.predicate {
                        map_expr(predicate, f);
                    }
                    map_exprs(&mut handler.stmts, f);
                }
            }
            TypedStmt::Pass { body, .. } | TypedStmt::MapLoop { body, .. } => map_exprs(body, f),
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
