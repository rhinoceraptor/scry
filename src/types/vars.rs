//! Scratch variables: assigning to them, and what is known about them where
//! paths through a block meet.

use super::*;

// What is known about each variable at one point in a block, in the order of
// `Checker::vars`. Variables assigned later aren't in it.
pub(super) struct VarStates(Vec<VarState>);

pub(super) struct VarState {
    // As in `VarInfo`.
    set: bool,
    ty: Type,
}

impl VarStates {
    // Whether variable `id` was set. One that didn't exist yet wasn't.
    pub(super) fn is_set(&self, id: usize) -> bool {
        self.0.get(id).is_some_and(|state| state.set)
    }
}

impl Checker<'_> {
    pub(super) fn var_states(&self) -> VarStates {
        let state = |var: &VarInfo| VarState {
            set: var.set,
            ty: var.ty,
        };
        VarStates(self.vars.iter().map(state).collect())
    }

    // Goes back to `before`, to check another path from the same point.
    // Variables assigned since then aren't set.
    pub(super) fn restore_vars(&mut self, before: &VarStates) {
        for (id, var) in self.vars.iter_mut().enumerate() {
            var.set = before.is_set(id);
            if let Some(state) = before.0.get(id) {
                var.ty = state.ty;
            }
        }
    }

    // Widens the types of variables where two paths meet. A variable can then
    // hold its value from either path, with the types in `self.vars` or in
    // `other`.
    pub(super) fn widen_vars(&mut self, other: &VarStates) {
        for (var, other) in self.vars.iter_mut().zip(&other.0) {
            if let Some(widened) = var.ty.widen(other.ty) {
                var.ty = widened;
            }
        }
    }

    // Updates the variables after a loop, which can end after any number of
    // passes, including none, or in the middle of one. Only variables that
    // were set `before` the loop are certain to be set after it.
    pub(super) fn leave_loop(&mut self, before: &VarStates) {
        for (id, var) in self.vars.iter_mut().enumerate() {
            var.set = before.is_set(id);
        }
        self.widen_vars(before);
        for var in &mut self.vars {
            if let Type::Str { .. } = var.ty {
                var.ty = var.widest;
            }
        }
    }

    // Returns the index of a variable that the script can't name, such as the
    // end of a loop.
    pub(super) fn hidden_var(&mut self, name: &str, ty: Type, span: Span) -> usize {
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

    // Checks `$name = value`, or an assignment such as `$name += value`, which
    // means `$name = $name + value`.
    pub(super) fn set_var(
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

    pub(super) fn check_var_bytes(&self, span: Span) -> Result<(), Diagnostic> {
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
}
