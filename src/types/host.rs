//! Functions the traced host gives the answer to: a constant found while
//! checking, such as `kaddr()`, or a value it shows as text, such as
//! `ksym()`.

use super::*;

/// The functions [`Checker::host_function`] checks.
pub(super) const HOST_FUNCTIONS: [&str; 7] = [
    "ksym",
    "kaddr",
    "strerror",
    "signal_name",
    "macaddr",
    "cgroup_path",
    "cgroupid",
];

impl Checker<'_> {
    #[inline(never)]
    pub(super) fn host_function(
        &mut self,
        name: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        match name {
            "ksym" => self.shown_as(Formatted::KernelSymbol, name, args, span),
            "strerror" => self.shown_as(Formatted::Error, name, args, span),
            "signal_name" => self.shown_as(Formatted::Signal, name, args, span),
            "cgroup_path" => self.shown_as(Formatted::Cgroup, name, args, span),
            "cgroupid" => {
                let path = literal(name, "/system.slice/ssh.service", args, span)?;
                let id = self
                    .target
                    .cgroup_id(path)
                    .map_err(|why| cant_find(span, name, path, &why))?;
                Ok((TypedExprKind::Int(id), Type::U64))
            }
            "macaddr" => self.mac_address(args, span),
            "kaddr" => {
                let symbol = literal(name, "vfs_read", args, span)?;
                let address = self
                    .target
                    .kernel_address(symbol)
                    .map_err(|why| cant_find(span, name, symbol, &why))?;
                Ok((TypedExprKind::Int(address), Type::U64))
            }
            _ => unreachable!("not a host function: {name}"),
        }
    }

    // `name(x)`, an integer shown as text.
    fn shown_as(
        &mut self,
        how: Formatted,
        name: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                format!("`{name}()` takes one integer"),
            ));
        };
        let value = self.int_expr(arg, &format!("the argument of `{name}()`"))?;
        Ok((value.kind, Type::Formatted(how)))
    }

    // `macaddr(x)`: the first 6 bytes of an array, since the kernel keeps
    // hardware addresses in longer ones too, or behind a pointer.
    fn mac_address(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`macaddr()` takes an array or pointer, as in `macaddr(args.skb->dev->dev_addr)`",
            ));
        };
        let from = match self.bytes_of(arg, "macaddr")? {
            ByteSource::Bytes { from, len } if len >= MAC_LEN => from,
            ByteSource::Bytes { len, .. } => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    arg.span,
                    format!("a MAC address takes {MAC_LEN} bytes, but this is {len}"),
                ));
            }
            ByteSource::Value(_) => {
                let (ptr, user) = self.pointer(arg, "macaddr")?;
                BytesFrom::Memory {
                    ptr: Box::new(ptr),
                    user,
                }
            }
        };
        Ok((
            TypedExprKind::ReadBytes(from),
            Type::Bytes {
                len: MAC_LEN,
                address: true,
            },
        ))
    }
}

// The one argument of a function that takes a string literal.
fn literal<'a>(
    name: &str,
    example: &str,
    args: &'a [ast::Expr],
    span: Span,
) -> Result<&'a str, Diagnostic> {
    match args {
        [
            ast::Expr {
                kind: ExprKind::Str(text),
                ..
            },
        ] => Ok(text),
        [other] => Err(Diagnostic::new(
            Code::TypeMismatch,
            other.span,
            format!("`{name}()` takes a string literal, as in `{name}(\"{example}\")`"),
        )),
        _ => Err(Diagnostic::new(
            Code::WrongArgCount,
            span,
            format!("`{name}()` takes one string, as in `{name}(\"{example}\")`"),
        )),
    }
}

fn cant_find(span: Span, name: &str, what: &str, why: &str) -> Diagnostic {
    Diagnostic::new(
        Code::ProbeUnverified,
        span,
        format!("can't resolve `{name}(\"{what}\")`: {why}"),
    )
}
