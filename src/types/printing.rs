//! Statements that print: `printf()`, `print()` of a value, and `printa()`.

use super::*;

// Returns what a format conversion needs, if a value of type `ty` doesn't fit
// it.
fn unfit(kind: crate::format::Kind, ty: Type) -> Option<&'static str> {
    let text = matches!(
        ty,
        Type::Str { .. }
            | Type::Formatted(_)
            | Type::UserSymbol
            | Type::Joined
            | Type::Bytes { address: true, .. }
            | Type::Tuple(_)
    );
    let (fits, wanted) = match kind {
        crate::format::Kind::Str => (text, "a string"),
        crate::format::Kind::Raw(_) => (
            matches!(
                ty,
                Type::Str { .. } | Type::Bytes { address: false, .. } | Type::Prefix { .. }
            ),
            "a buffer from `buf()`",
        ),
        _ => (ty.is_int(), "an integer"),
    };
    (!fits).then_some(wanted)
}

/// The most arguments that one `printf` can take.
pub const MAX_PRINTF_ARGS: usize = 16;

impl Checker<'_> {
    // Checks `printf("format", args...)`, `errorf()` or `warnf()`. The format
    // must be a string literal, and each argument must fit its conversion.
    pub(super) fn printf(
        &mut self,
        function: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let Some((first, rest)) = args.split_first() else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                format!("`{function}()` needs a format string"),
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
                format!(
                    "`{function}()` takes at most {MAX_PRINTF_ARGS} arguments after the format"
                ),
            ));
        }
        if conversions.iter().any(|c| c.value) {
            return Err(Diagnostic::new(
                Code::InvalidFormat,
                first.span,
                format!(
                    "`%@` marks where `printa()` shows each value, so `{function}()` can't use it"
                ),
            ));
        }
        let mut typed = Vec::new();
        for (arg, conversion) in rest.iter().zip(conversions) {
            let named = match conversion.kind {
                format::Kind::Str => self.enum_name(arg)?,
                _ => None,
            };
            let arg = match named {
                Some(named) => named,
                None => self.expr(arg)?,
            };
            if !matches!(
                arg.ty,
                Type::Formatted(_)
                    | Type::UserSymbol
                    | Type::Joined
                    | Type::Prefix { .. }
                    | Type::Bytes { .. }
                    | Type::Tuple(_)
            ) {
                self.refuse_stack(&arg)?;
            }
            if let Some(wanted) = unfit(conversion.kind, arg.ty) {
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
        let severity = match function {
            "errorf" => Some(Severity::Error),
            "warnf" => Some(Severity::Warning),
            _ => None,
        };
        let stmt = self.push_printf(text.clone(), typed, span);
        if let Some(severity) = severity
            && let Some(format) = self.formats.last_mut()
        {
            format.report = Some(Report {
                severity,
                file: self.source.file_name(span).to_string(),
                line: self.source.line_col(span).0 as u32,
            });
        }
        Ok(stmt)
    }

    fn push_printf(&mut self, text: String, args: Vec<TypedExpr>, span: Span) -> TypedStmt {
        self.formats.push(FormatInfo {
            text,
            args: args.iter().map(|a| a.ty).collect(),
            report: None,
        });
        TypedStmt::Printf {
            format: self.formats.len() - 1,
            args,
            span,
        }
    }

    // If a kernel value has an enum type, returns it with a type that shows it
    // as its name in the enum, for `%s`. Returns `None` for anything else.
    #[inline(never)]
    fn enum_name(&mut self, arg: &ast::Expr) -> Result<Option<TypedExpr>, Diagnostic> {
        let Some(place) = self.kernel_place(arg)? else {
            return Ok(None);
        };
        let btf = self.btf(arg.span)?;
        let crate::btf::Kind::Enum { values, .. } = btf.kind(btf.resolve(place.ty)) else {
            return Ok(None);
        };
        let names: EnumNames = btf
            .enum_values(*values)
            .iter()
            .map(|v| (v.value, btf.name(v.name).to_string()))
            .collect();
        let typed = self.expr(arg)?;
        let index = match self.enums.iter().position(|e| *e == names) {
            Some(index) => index,
            None => {
                self.enums.push(names);
                self.enums.len() - 1
            }
        };
        Ok(Some(TypedExpr {
            ty: Type::Formatted(Formatted::Enum {
                names: index as u32,
            }),
            ..typed
        }))
    }

    // Checks `print(value)`. This becomes a `printf` of one value and a
    // newline, with the conversion that fits its type.
    #[inline(never)]
    pub(super) fn print_value(
        &mut self,
        arg: &ast::Expr,
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let typed = match self.enum_name(arg)? {
            Some(named) => named,
            None => self.expr(arg)?,
        };
        let conversion = match typed.ty {
            Type::Int { signed: true } => "%d",
            Type::Int { signed: false } => "%u",
            Type::Bytes { address: false, .. } | Type::Prefix { .. } => "%r",
            Type::Stack { .. } => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    typed.span,
                    format!(
                        "{} can only be a map key, as in `@[{}] = count()`",
                        typed.ty.describe(),
                        typed.ty.name()
                    ),
                ));
            }
            Type::Str { .. }
            | Type::Formatted(_)
            | Type::UserSymbol
            | Type::Joined
            | Type::Bytes { address: true, .. }
            | Type::Tuple(_) => "%s",
        };
        Ok(self.push_printf(format!("{conversion}\n"), vec![typed], span))
    }

    // Checks `printa(format, @map)`, which prints a line for each entry. The
    // arguments of the format are the parts of the key and the value. The
    // value is shown by `%@`, or by the last conversion if there is no `%@`.
    pub(super) fn printa(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let usage = "`printa()` takes a format and a map, as in `printa(\"%-16s %@d\\n\", @calls)`";
        let [first, map_arg] = args else {
            return Err(Diagnostic::new(Code::WrongArgCount, span, usage));
        };
        let ExprKind::Str(text) = &first.kind else {
            return Err(Diagnostic::new(
                Code::InvalidFormat,
                first.span,
                "the format must be a string literal, such as \"%s %@d\\n\"",
            ));
        };
        let ExprKind::Map { name, keys } = &map_arg.kind else {
            return Err(Diagnostic::new(Code::TypeMismatch, map_arg.span, usage));
        };
        if !keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                map_arg.span,
                "`printa()` takes a whole map, without a key",
            ));
        }
        let Some(index) = self.maps.iter().position(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                map_arg.span,
                format!("unknown map `{}`", map_name(name)),
            )
            .with_note("a map exists once a probe assigns to it, as in `@name = count()`"));
        };
        let info = &self.maps[index];
        let value = match info.value {
            MapValue::Count => Type::U64,
            MapValue::Sum { signed }
            | MapValue::Min { signed }
            | MapValue::Max { signed }
            | MapValue::Avg { signed }
            | MapValue::Value { signed } => Type::Int { signed },
            MapValue::Str { len } => Type::Str { len },
            MapValue::Tuple(elements) => Type::Tuple(elements),
            other => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    map_arg.span,
                    format!(
                        "`printa()` shows one number per entry, but `{}` holds {}; `print()` shows it",
                        info.display_name(),
                        other.name()
                    ),
                ));
            }
        };
        let parsed = format::parse(text)
            .map_err(|err| Diagnostic::new(Code::InvalidFormat, first.span, err.message))?;
        let conversions: Vec<_> = parsed.conversions().collect();
        let marked: Vec<usize> = (0..conversions.len())
            .filter(|&i| conversions[i].value)
            .collect();
        if marked.len() > 1 {
            return Err(Diagnostic::new(
                Code::InvalidFormat,
                first.span,
                "only one conversion can show the value with `%@`",
            ));
        }
        let mut types = info.key.clone();
        if conversions.len() != types.len() + 1 {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                first.span,
                format!(
                    "the format has {} conversion{}, but `{}` has {} key part{} and a value",
                    conversions.len(),
                    if conversions.len() == 1 { "" } else { "s" },
                    info.display_name(),
                    types.len(),
                    if types.len() == 1 { "" } else { "s" },
                ),
            ));
        }
        let value_at = marked.first().copied().unwrap_or(types.len());
        types.insert(value_at, value);
        for (i, (ty, conversion)) in types.iter().zip(&conversions).enumerate() {
            if let Type::Stack { .. } = ty {
                return Err(unsupported(
                    first.span,
                    "a stack can't be shown by a format; `print()` shows it",
                ));
            }
            if let Some(wanted) = unfit(conversion.kind, *ty) {
                let what = if i == value_at {
                    "the value".to_string()
                } else {
                    format!("key part {}", i + 1 - usize::from(i > value_at))
                };
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    first.span,
                    format!(
                        "conversion {} needs {wanted}, but {what} is {}",
                        i + 1,
                        ty.describe()
                    ),
                ));
            }
        }
        self.formats.push(FormatInfo {
            text: text.clone(),
            args: types,
            report: None,
        });
        Ok(TypedStmt::Printa {
            map: MapId(index),
            format: self.formats.len() - 1,
            value_at,
            span,
        })
    }

    // Checks `strftime("%H:%M:%S", nsecs)`.
    #[inline(never)]
    pub(super) fn strftime(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [format, time] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`strftime()` takes a format and a time from `nsecs`, as in `strftime(\"%H:%M:%S\", nsecs)`",
            ));
        };
        let ExprKind::Str(text) = &format.kind else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                format.span,
                "`strftime()`'s format must be a string literal",
            ));
        };
        crate::timefmt::check(text)
            .map_err(|message| Diagnostic::new(Code::InvalidFormat, format.span, message))?;
        let time = self.int_expr(time, "`strftime()`'s time")?;
        let index = match self.time_formats.iter().position(|f| f == text) {
            Some(index) => index,
            None => {
                self.time_formats.push(text.clone());
                self.time_formats.len() - 1
            }
        };
        Ok((
            time.kind,
            Type::Formatted(Formatted::Time {
                format: index as u32,
            }),
        ))
    }
}
