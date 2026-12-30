//! Expressions, and the types that they give.

use super::*;

// Converts an integer for a cast such as `(u32)x`. An unsigned value is masked
// to its size. A signed one is shifted up and back down, which extends its
// sign.
fn int_cast(operand: TypedExpr, size: u32, signed: bool) -> TypedExpr {
    let span = operand.span;
    let ty = Type::Int { signed };
    if size == 8 {
        return TypedExpr { ty, ..operand };
    }
    let bits = u64::from(size) * 8;
    if !signed {
        let mask = TypedExpr::uint((1 << bits) - 1, span);
        return TypedExpr::binary(
            BinaryOp::BitAnd,
            TypedExpr { ty, ..operand },
            mask,
            ty,
            span,
        );
    }
    // The shift right is arithmetic because its left side is signed.
    let shift = TypedExpr::uint(64 - bits, span);
    let up = TypedExpr::binary(BinaryOp::Shl, operand, shift.clone(), ty, span);
    TypedExpr::binary(BinaryOp::Shr, up, shift, ty, span)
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

// Whether an expression always has the same value, which is the case for
// literals, script arguments and operations on them.
pub(super) fn is_constant(expr: &TypedExpr) -> bool {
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

impl Checker<'_> {
    pub(super) fn expr(&mut self, expr: &ast::Expr) -> Result<TypedExpr, Diagnostic> {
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
            } if let Some(part) = self.pair_field(base, field, expr.span) => part?,
            ExprKind::Field {
                base,
                field,
                arrow: false,
            } if matches!(base.kind, ExprKind::Map { .. } | ExprKind::Var(_))
                && let Some(stat) = self.stat(base, field, expr.span)? =>
            {
                stat
            }
            ExprKind::Field { .. } if let Some(place) = self.kernel_place(expr)? => {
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
            ExprKind::Index { .. } if let Some(place) = self.kernel_place(expr)? => {
                self.finish_place(place, expr.span)?
            }
            ExprKind::Index { base, index } => match &index[..] {
                [index] => self.tracepoint_element(base, index, expr.span)?,
                _ => return Err(places::one_index(expr.span)),
            },
            ExprKind::Call { name, args } => self.call(expr, name, args)?,
            ExprKind::StructType(_) => return Err(misplaced_type(expr)),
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
                    return Err(Diagnostic::new(
                        Code::UnknownName,
                        expr.span,
                        format!("unknown name `{name}`"),
                    )
                    .with_note(format!("the builtins are {}", builtin_names().join(", "))));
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
