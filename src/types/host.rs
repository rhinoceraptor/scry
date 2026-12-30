//! Functions that depend on the traced host. Some become a constant while the
//! script is checked, such as `kaddr()`. Others return a value that the host
//! shows as text, such as `ksym()`, a register, whose name depends on the
//! architecture, or a stack, whose frames the host names.

use super::*;

/// The functions [`Checker::host_function`] checks.
pub(super) const HOST_FUNCTIONS: [&str; 13] = [
    "ksym",
    "kaddr",
    "strerror",
    "signal_name",
    "macaddr",
    "cgroup_path",
    "cgroupid",
    "reg",
    "kstack",
    "ustack",
    "kptr",
    "uptr",
    "uaddr",
];

const EXAMPLE_REGISTER: &str = if cfg!(target_arch = "x86_64") {
    "rdi"
} else {
    "x0"
};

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
            "uaddr" => self.user_address(args, span),
            "reg" => self.register(args, span),
            "kstack" | "ustack" => self.stack(name, args, span),
            // By itself, the result is only the address. Functions and
            // operators that read through it, such as `str()` or `->`, check
            // which of the two it was.
            "kptr" | "uptr" => {
                let [arg] = args else {
                    return Err(Diagnostic::new(
                        Code::WrongArgCount,
                        span,
                        format!("`{name}()` takes one address, as in `str({name}(args.filename))`"),
                    ));
                };
                let value = self.int_expr(arg, &format!("the argument of `{name}()`"))?;
                Ok((value.kind, Type::U64))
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

    // Checks `name(x)`, whose result is an integer that is shown as text.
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

    // Checks `uaddr("main")`, the address of a symbol in the program or
    // library that the block's probes are in.
    fn user_address(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let symbol = literal("uaddr", "main", args, span)?;
        let mut binaries: Vec<&str> = self
            .probes
            .iter()
            .map(|p| p.binary.as_deref().unwrap_or(""))
            .collect();
        binaries.dedup();
        let binary = match binaries[..] {
            [binary] if !binary.is_empty() => binary,
            [_, _, ..] if !binaries.contains(&"") => {
                return Err(unsupported(
                    span,
                    "this block's probes are in several files, which have their own addresses",
                )
                .with_note("write a block for each file"));
            }
            _ => {
                return Err(unsupported(
                    span,
                    "`uaddr()` finds a symbol in the file a uprobe, uretprobe or usdt probe is in, so only their blocks have it",
                ));
            }
        };
        let address = self
            .target
            .user_address(std::path::Path::new(binary), symbol, self.process)
            .map_err(|why| cant_find(span, "uaddr", symbol, &why))?;
        Ok((TypedExprKind::Int(address), Type::U64))
    }

    // Checks `reg("rax")`, the value of a register when the probe fired.
    fn register(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let name = literal("reg", EXAMPLE_REGISTER, args, span)?;
        if self.context.in_userspace() {
            return Err(unsupported(
                span,
                "`reg()` reads the traced event's registers, so BEGIN, END and interval blocks don't have it",
            ));
        }
        if let Some(probe) = self.probes.iter().find(|p| !p.registers) {
            return Err(unsupported(
                span,
                format!("{} doesn't have registers to read", probe.what),
            )
            .with_note("`reg()` is for kprobe, kretprobe, uprobe, uretprobe and usdt probes"));
        }
        let Some(offset) = crate::arch::whole_register_offset(name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                args[0].span,
                format!("this machine has no register `{name}` for `reg()`"),
            )
            .with_note(format!(
                "the registers are {}",
                crate::arch::WHOLE_REGISTERS
            )));
        };
        Ok((TypedExprKind::Arg { offset, size: 8 }, Type::U64))
    }

    // Checks `kstack(8)`, `kstack(perf)` or `kstack(perf, 8)`. The arguments
    // say how many frames to keep and how to show them.
    fn stack(
        &mut self,
        name: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let style = |arg: &ast::Expr| match &arg.kind {
            ExprKind::Ident(style) if style == "perf" => Some(FrameStyle::Perf),
            ExprKind::Ident(style) if style == "raw" => Some(FrameStyle::Raw),
            _ => None,
        };
        let (style, depth) = match args {
            [arg] => match style(arg) {
                Some(style) => (style, None),
                None => (FrameStyle::Named, Some(arg)),
            },
            [first, depth] if let Some(style) = style(first) => (style, Some(depth)),
            _ => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    format!(
                        "use `{name}(FRAMES)`, `{name}(perf)`, `{name}(raw)` or `{name}(perf, FRAMES)`"
                    ),
                ));
            }
        };
        let depth = match depth {
            None => Frames::MAX_DEPTH,
            Some(arg) => {
                let depth = self.constant(arg, &format!("`{name}()`'s number of frames"))?;
                u8::try_from(depth)
                    .ok()
                    .filter(|d| (1..=Frames::MAX_DEPTH).contains(d))
                    .ok_or_else(|| {
                        Diagnostic::new(
                            Code::TypeMismatch,
                            arg.span,
                            format!("a stack keeps from 1 to {} frames", Frames::MAX_DEPTH),
                        )
                    })?
            }
        };
        let plain = self.expr(&ast::Expr {
            kind: ExprKind::Ident(name.to_string()),
            span,
        })?;
        Ok((
            plain.kind,
            Type::Stack {
                user: name == "ustack",
                frames: Frames { depth, style },
            },
        ))
    }

    // Checks `macaddr(x)`, which uses the first 6 bytes of an array. The array
    // can be longer, or behind a pointer, because the kernel also stores
    // hardware addresses in those ways.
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

// Returns the argument of a function that takes a single string literal.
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
