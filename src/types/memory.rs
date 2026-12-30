//! Expressions that read memory or follow a pointer.

use super::*;

impl Checker<'_> {
    // Checks `args.NAME[i]` for an array in a tracepoint, which reads one
    // element from the record.
    pub(super) fn tracepoint_element(
        &mut self,
        base: &ast::Expr,
        index: &ast::Expr,
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let ExprKind::Field {
            base: args,
            field,
            arrow: false,
        } = &base.kind
        else {
            return Err(unsupported(
                span,
                "only arrays and kernel pointers can be indexed, such as `args.args[1]` or `args.file->f_path`",
            ));
        };
        let (found, _) = self.arg(args, field, base.span)?;
        let (len, elem, signed) = match found.kind {
            FieldKind::Array { len, elem, signed } => (len, elem, signed),
            FieldKind::CharArray { len } => (len, 1, false),
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    base.span,
                    format!("`args.{field}` is `{}`, which isn't an array", found.c_type),
                ));
            }
        };
        let i = match self.index(index)? {
            places::Index::Constant(i) => i,
            // Read this through the address of the context, because the
            // verifier refuses a load from the context at an offset that it
            // doesn't know.
            places::Index::Runtime(index) => {
                let context = TypedExpr {
                    kind: TypedExprKind::Context,
                    ty: Type::U64,
                    span,
                };
                let base = places::offset_by(context, found.offset);
                let ptr = places::element_address(base, index, elem, Some(len));
                return Ok((
                    TypedExprKind::Load {
                        ptr: Box::new(ptr),
                        offset: 0,
                        size: elem,
                        user: false,
                    },
                    Type::Int { signed },
                ));
            }
        };
        if i >= u64::from(len) {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                index.span,
                format!("`args.{field}` has {len} elements, so the index must be below {len}"),
            ));
        }
        Ok((
            TypedExprKind::Arg {
                offset: found.offset + i as u32 * elem,
                size: elem,
            },
            Type::Int { signed },
        ))
    }

    // Checks `str(args.ptr)` or `str(args.ptr, len)`. The pointer must come
    // directly from an argument, because that tells us which memory it points
    // to. For system calls this is user memory, and for other tracepoints it
    // is kernel memory.
    pub(super) fn read_str(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        // `str($1)` is the argument as a string.
        if let [arg] = args
            && let ExprKind::Var(name) = &arg.kind
            && is_script_arg(name)
            && name != "#"
        {
            let text = self.param(name, arg.span)?.to_string();
            let typed = self.expr(&ast::Expr {
                kind: ExprKind::Str(text),
                span: arg.span,
            })?;
            return Ok((typed.kind, typed.ty));
        }
        let (ptr, len) = match args {
            [ptr] => (ptr, None),
            [ptr, len] => (ptr, Some(len)),
            _ => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`str()` takes a pointer and an optional length, as in `str(args.filename)`",
                ));
            }
        };
        let len = match len {
            None => DEFAULT_STR_LEN,
            Some(ast::Expr {
                kind: ExprKind::Int(n),
                ..
            }) if (1..=MAX_STR_LEN as u64).contains(n) => *n as usize,
            Some(other) => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    other.span,
                    format!("the length must be a number from 1 to {MAX_STR_LEN}"),
                ));
            }
        };
        let (ptr, user) = self.pointer(ptr, "str")?;
        Ok((
            TypedExprKind::ReadStr {
                ptr: Box::new(ptr),
                user,
            },
            Type::Str { len },
        ))
    }

    // Checks `buf(x)` or `buf(x, n)` for an array or struct, or `buf(ptr, n)`
    // for memory. The result has all of the bytes, including NULs.
    pub(super) fn buf(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let (arg, len, requested) = match args {
            [arg] => (arg, None, None),
            [arg, len] => (arg, Some(len), None),
            [arg, len, max] => (
                arg,
                Some(max),
                Some(self.int_expr(len, "the buffer length")?),
            ),
            _ => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "use `buf(array)`, `buf(ptr, length)` or `buf(ptr, runtime_length, max)`",
                ));
            }
        };
        let len = match len {
            None => None,
            Some(ast::Expr {
                kind: ExprKind::Int(n),
                ..
            }) if (1..=MAX_BUF_LEN as u64).contains(n) => Some(*n as usize),
            Some(other) => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    other.span,
                    format!("the length must be a number from 1 to {MAX_BUF_LEN}"),
                ));
            }
        };
        let bytes = |from, len| {
            if let Some(requested) = requested {
                let (ptr, user) = match from {
                    BytesFrom::Memory { ptr, user } => (ptr, user),
                    BytesFrom::Context { offset } => {
                        let context = TypedExpr {
                            kind: TypedExprKind::Context,
                            ty: Type::U64,
                            span,
                        };
                        (Box::new(places::offset_by(context, offset)), false)
                    }
                };
                return Ok((
                    TypedExprKind::ReadPrefix {
                        ptr,
                        user,
                        len: Box::new(requested),
                    },
                    Type::Prefix { max: len },
                ));
            }
            Ok((
                TypedExprKind::ReadBytes(from),
                Type::Bytes {
                    len,
                    address: false,
                },
            ))
        };
        match (self.bytes_of(arg, "buf")?, len) {
            (ByteSource::Bytes { from, len: whole }, len) => {
                let len = len.unwrap_or(whole);
                if len > whole || len > MAX_BUF_LEN {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        arg.span,
                        format!(
                            "`buf()` reads at most {} bytes of this, since it is {whole} bytes long",
                            whole.min(MAX_BUF_LEN)
                        ),
                    ));
                }
                bytes(from, len)
            }
            (ByteSource::Value(_), None) => Err(Diagnostic::new(
                Code::WrongArgCount,
                arg.span,
                "`buf()` of a pointer needs a length, as in `buf(args.buf, 16)`",
            )),
            (ByteSource::Value(_), Some(len)) => {
                let (ptr, user) = self.pointer(arg, "buf")?;
                bytes(
                    BytesFrom::Memory {
                        ptr: Box::new(ptr),
                        user,
                    },
                    len,
                )
            }
        }
    }

    // Returns where to copy the bytes of `expr` from, if it is an array or
    // struct. That can be an array field of a tracepoint, or a place in memory
    // with a kernel type. For anything else, returns its value.
    pub(super) fn bytes_of(
        &mut self,
        expr: &ast::Expr,
        function: &str,
    ) -> Result<ByteSource, Diagnostic> {
        use crate::btf::Kind;
        if let Some(place) = self.kernel_place(expr)? {
            let btf = self.btf(expr.span)?;
            let user = place.user;
            let ty = btf.resolve(place.ty);
            if matches!(
                btf.kind(ty),
                Kind::Array { .. } | Kind::Struct(_) | Kind::Union(_)
            ) {
                self.refuse_reads_in_userspace(expr.span)?;
                let len = btf.size(ty).unwrap_or(0) as usize;
                let places::Location::Memory { ptr, offset } = place.place else {
                    return Err(unsupported(
                        expr.span,
                        format!("`{function}()` can't read a struct passed by value"),
                    ));
                };
                return Ok(ByteSource::Bytes {
                    from: BytesFrom::Memory {
                        ptr: Box::new(places::offset_by(ptr, offset)),
                        user,
                    },
                    len,
                });
            }
        }
        if let ExprKind::Field {
            base,
            field,
            arrow: false,
        } = &expr.kind
            && matches!(&base.kind, ExprKind::Ident(b) if b == "args")
            && !self.context.in_userspace()
            && let Ok((found, _)) = self.arg(base, field, expr.span)
            && let FieldKind::Array { len, elem, .. } = found.kind
        {
            return Ok(ByteSource::Bytes {
                from: BytesFrom::Context {
                    offset: found.offset,
                },
                len: (len * elem) as usize,
            });
        }
        let typed = self.expr(expr)?;
        Ok(match typed.kind {
            TypedExprKind::CharArrayArg { offset, len } => ByteSource::Bytes {
                from: BytesFrom::Context { offset },
                len: len as usize,
            },
            _ => ByteSource::Value(typed),
        })
    }

    // Returns the pointer that `function()` reads through, and whether it
    // points to user memory. Pointers from `syscalls:*` tracepoints and user
    // probes do. Pointers from kernel functions and other tracepoints point to
    // kernel memory.
    pub(super) fn pointer(
        &mut self,
        ptr: &ast::Expr,
        function: &str,
    ) -> Result<(TypedExpr, bool), Diagnostic> {
        self.refuse_reads_in_userspace(ptr.span)?;
        // When copying bytes that start partway into a buffer, use the same
        // kind of memory as for the pointer to the buffer.
        if function == "buf"
            && let ExprKind::Binary {
                op: BinaryOp::Add,
                lhs,
                rhs,
            } = &ptr.kind
        {
            let (base, user) = self.pointer(lhs, function)?;
            let offset = self.int_expr(rhs, "a byte offset")?;
            return Ok((places::element_address(base, offset, 1, None), user));
        }
        // `uptr(p)` and `kptr(p)` say which memory an address is in. The
        // addresses from `uaddr()` and `kaddr()` are always in user and kernel
        // memory.
        if let ExprKind::Call { name, args } = &ptr.kind
            && let Some(user) = places::address_space_of(name)
        {
            let (kind, ty) = self.host_function(name, args, ptr.span)?;
            let value = TypedExpr {
                kind,
                ty,
                span: ptr.span,
            };
            return Ok((value, user));
        }
        // A value with a kernel type, such as an argument of a kernel function
        // or a member reached through one, is in kernel memory, unless
        // `uptr()` was used to reach it.
        if let Some(place) = self.kernel_place(ptr)? {
            let btf = self.btf(ptr.span)?;
            if !matches!(
                btf.kind(btf.resolve(place.ty)),
                crate::btf::Kind::Ptr { .. }
            ) {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    ptr.span,
                    format!(
                        "`{function}()` needs a pointer, but this is `{}`",
                        btf.describe(place.ty)
                    ),
                ));
            }
            let user = place.user;
            return Ok((place.load(8, ptr.span), user));
        }
        let (found, user, field) = match &ptr.kind {
            ExprKind::Field { base, field, .. } => {
                let (found, user) = self.arg(base, field, ptr.span)?;
                (found, user, format!("args.{field}"))
            }
            ExprKind::Ident(name) if name == "retval" => {
                let found = self.retval_field(ptr.span)?;
                let user = self.probes.iter().all(|p| p.user_memory).then_some(true);
                // The `retval` of a uretprobe is an integer in scripts, but it
                // can be used as a pointer here.
                let found = Field {
                    kind: FieldKind::Pointer,
                    ..found
                };
                (found, user, "retval".to_string())
            }
            _ => {
                return Err(unsupported(
                    ptr.span,
                    format!(
                        "`{function}()` only reads pointer arguments such as `args.filename` so far"
                    ),
                )
                .with_note("for any other address, say whose memory it is in with `uptr(...)` or `kptr(...)`"));
            }
        };
        if found.kind != FieldKind::Pointer {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                ptr.span,
                format!(
                    "`{function}()` needs a pointer, but `{field}` is `{}`",
                    found.c_type
                ),
            ));
        }
        let Some(user) = user else {
            return Err(Diagnostic::new(
                Code::Unsupported,
                ptr.span,
                format!("`{function}()` can't tell user pointers from kernel ones when a block mixes syscall and other tracepoints"),
            )
            .with_note("split the probes into separate blocks, or say which with `uptr(...)` or `kptr(...)`"));
        };
        let ptr = TypedExpr {
            kind: field_value(&found).0,
            ty: Type::U64,
            span: ptr.span,
        };
        Ok((ptr, user))
    }

    pub(super) fn kglobal(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        if !self.context.in_userspace() {
            return Err(unsupported(
                span,
                "`kglobal()` runs in BEGIN, END and interval blocks",
            ));
        }
        let [global, index] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                r#"`kglobal()` takes a name and index, as in `kglobal("avenrun", 0)`"#,
            ));
        };
        if !matches!(&global.kind, ExprKind::Str(name) if name == "avenrun") {
            return Err(unsupported(
                global.span,
                "`kglobal()` only exposes `avenrun`",
            ));
        }
        let ExprKind::Int(i @ 0..=2) = index.kind else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                index.span,
                "the avenrun index must be 0, 1 or 2",
            ));
        };
        Ok((TypedExprKind::Avenrun(i as usize), Type::U64))
    }

    pub(super) fn symbol_name(
        &mut self,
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
        let ty = if name == "syscall" {
            Type::Formatted(Formatted::Syscall)
        } else if self.context.in_userspace() {
            return Err(unsupported(span, "`usym()` needs a probe's process ID"));
        } else {
            Type::UserSymbol
        };
        let value = self.int_expr(arg, &format!("the argument of `{name}()`"))?;
        Ok((value.kind, ty))
    }
}
