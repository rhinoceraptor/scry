//! Functions on strings and memory: `strlen()`, `str_concat()`,
//! `strcontains()`, `strstr()` and `memcmp()`.

use super::*;

/// The functions [`Checker::string_function`] checks.
pub(super) const STRING_FUNCTIONS: [&str; 5] =
    ["strlen", "str_concat", "strcontains", "strstr", "memcmp"];

/// The most work that a search may take, which is the length of the string
/// that it looks in, times the length of the string to find. We generate
/// separate code to compare each position.
pub const MAX_SEARCH: usize = 16 << 10;

impl Checker<'_> {
    #[inline(never)]
    pub(super) fn string_function(
        &mut self,
        name: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let wrong_count = |usage: &str| Diagnostic::new(Code::WrongArgCount, span, usage);
        match name {
            "strlen" => {
                let [arg] = args else {
                    return Err(wrong_count(
                        "`strlen()` takes one string, as in `strlen(comm)`",
                    ));
                };
                let string = self.string_arg(name, arg)?;
                if let TypedExprKind::Str(bytes) = &string.kind {
                    return Ok((TypedExprKind::Int(bytes.len() as u64), Type::U64));
                }
                Ok((TypedExprKind::StrLen(Box::new(string)), Type::U64))
            }
            "str_concat" => {
                let [lhs, rhs] = args else {
                    return Err(wrong_count(
                        "`str_concat()` takes two strings, as in `str_concat(comm, \"!\")`",
                    ));
                };
                let (lhs, rhs) = (self.string_arg(name, lhs)?, self.string_arg(name, rhs)?);
                // A `char` array can be full, with no NUL, so nothing is
                // subtracted from the lengths.
                let len = string_len(&lhs) + string_len(&rhs);
                if len > MAX_STR_LEN {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        span,
                        format!(
                            "these strings can take {} and {} bytes, {len} together, over the limit of {MAX_STR_LEN}",
                            string_len(&lhs),
                            string_len(&rhs)
                        ),
                    )
                    .with_note("`str(ptr, n)` reads a shorter string"));
                }
                Ok((
                    TypedExprKind::StrConcat {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    Type::Str { len },
                ))
            }
            "strcontains" | "strstr" => {
                let [haystack, needle] = args else {
                    return Err(wrong_count(&format!(
                        "`{name}()` takes a string to look in and one to find, as in `{name}(comm, \"sql\")`"
                    )));
                };
                let haystack = self.string_arg(name, haystack)?;
                let needle = self.string_arg(name, needle)?;
                let (len, find) = match &needle.kind {
                    TypedExprKind::Str(bytes) => (string_len(&haystack), bytes.len()),
                    _ => (string_len(&haystack), string_len(&needle)),
                };
                if len * find > MAX_SEARCH {
                    return Err(Diagnostic::new(
                        Code::ExpressionTooComplex,
                        span,
                        format!(
                            "looking for up to {find} bytes in up to {len} takes too much code: the two multiplied can be at most {MAX_SEARCH}"
                        ),
                    )
                    .with_note("`str(ptr, n)` reads a shorter string"));
                }
                Ok((
                    TypedExprKind::StrSearch {
                        haystack: Box::new(haystack),
                        needle: Box::new(needle),
                        index: name == "strstr",
                    },
                    Type::I64,
                ))
            }
            "memcmp" => {
                let [lhs, rhs, len] = args else {
                    return Err(wrong_count(
                        "`memcmp()` takes two pointers, arrays or strings and how many bytes to compare, as in `memcmp(args.buf, \"GET \", 4)`",
                    ));
                };
                let what = "how many bytes `memcmp()` compares";
                let count = self.int_expr(len, what)?;
                let count = is_constant(&count).then(|| evaluate::evaluate(&count, &[]));
                let Some(count) = count.filter(|n| (1..=MAX_STR_LEN as u64).contains(n)) else {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        len.span,
                        format!("{what} must be a constant from 1 to {MAX_STR_LEN}"),
                    ));
                };
                let count = count as usize;
                let (lhs, rhs) = (self.memory(lhs, count)?, self.memory(rhs, count)?);
                Ok((
                    TypedExprKind::StrNcmp {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        len: count,
                    },
                    Type::I64,
                ))
            }
            _ => unreachable!("not a string function: {name}"),
        }
    }

    fn string_arg(&mut self, name: &str, arg: &ast::Expr) -> Result<TypedExpr, Diagnostic> {
        let typed = self.expr(arg)?;
        if matches!(typed.ty, Type::Str { .. }) {
            return Ok(typed);
        }
        let err = Diagnostic::new(
            Code::TypeMismatch,
            arg.span,
            format!("`{name}()` takes strings, not {}", typed.ty.describe()),
        );
        Err(if typed.ty.is_int() {
            err.with_note("`str(ptr)` reads the string a pointer points to")
        } else {
            err
        })
    }

    // Checks one side of a `memcmp()` of `count` bytes. This is an array,
    // struct or string with at least that many bytes, or the memory that a
    // pointer points to.
    fn memory(&mut self, arg: &ast::Expr, count: usize) -> Result<TypedExpr, Diagnostic> {
        let read = |from| TypedExpr {
            kind: TypedExprKind::ReadBytes(from),
            ty: Type::Bytes {
                len: count,
                address: false,
            },
            span: arg.span,
        };
        let (typed, len) = match self.bytes_of(arg, "memcmp")? {
            ByteSource::Bytes { from, len } => (read(from), len),
            ByteSource::Value(typed) => match typed.ty {
                Type::Str { len }
                | Type::Bytes {
                    len,
                    address: false,
                } => (typed, len),
                Type::Int { .. } => {
                    let (ptr, user) = self.pointer(arg, "memcmp")?;
                    let from = BytesFrom::Memory {
                        ptr: Box::new(ptr),
                        user,
                    };
                    (read(from), count)
                }
                other => {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        arg.span,
                        format!(
                            "`memcmp()` compares pointers, arrays and strings, not {}",
                            other.describe()
                        ),
                    ));
                }
            },
        };
        if len < count {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                format!("this is {len} bytes long, so `memcmp()` can't compare {count} of it"),
            ));
        }
        Ok(typed)
    }
}

fn string_len(expr: &TypedExpr) -> usize {
    match expr.ty {
        Type::Str { len } => len,
        other => unreachable!("{other:?} isn't a string"),
    }
}

/// Whether `expr` appends something to variable `var`. Assigning `expr` to
/// `var` then makes the string longer each time.
pub(super) fn appends_to(expr: &TypedExpr, var: usize) -> bool {
    let joined = matches!(expr.kind, TypedExprKind::StrConcat { .. }) && reads_var(expr, var);
    joined || children(expr).into_iter().any(|c| appends_to(c, var))
}
