//! Calls to functions that give a value.

use super::*;

// Returns the error for a `container_of()` that the parser couldn't turn into
// other expressions, or for a `struct NAME` in a place where it isn't allowed.
// This is separate from `expr` to keep that function's frame small, because it
// recurses for every level of an expression.
#[inline(never)]
pub(super) fn misplaced_type(expr: &ast::Expr) -> Diagnostic {
    match &expr.kind {
        ExprKind::StructType(name) => Diagnostic::new(
            Code::TypeMismatch,
            expr.span,
            format!("`struct {name}` is a type, not a value"),
        )
        .with_note("types go in `sizeof()`, `offsetof()`, `container_of()` and casts"),
        ExprKind::Call { name, .. } if name == "is_err" => Diagnostic::new(
            Code::WrongArgCount,
            expr.span,
            "`is_err()` takes one pointer",
        ),
        _ => Diagnostic::new(
            Code::WrongArgCount,
            expr.span,
            "`container_of()` takes a pointer, a struct and its member, as in `container_of(p, struct sock, sk_node)`",
        ),
    }
}

fn no_struct(name: &str, span: Span) -> Diagnostic {
    Diagnostic::new(
        Code::UnknownName,
        span,
        format!("the kernel's types have no `struct {name}`"),
    )
}

// `pton("10.1.2.3")`: converts an IPv4 address to an integer in network byte
// order, which is how the kernel stores it. `ntop()` shows this integer as the
// same address.
#[inline(never)]
fn pton(args: &[ast::Expr], span: Span) -> Result<u64, Diagnostic> {
    let [
        ast::Expr {
            kind: ExprKind::Str(text),
            span: arg_span,
        },
    ] = args
    else {
        return Err(Diagnostic::new(
            Code::WrongArgCount,
            span,
            "`pton()` takes an address as a string, as in `pton(\"10.1.2.3\")`",
        ));
    };
    match text.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(address)) => Ok(u32::from_le_bytes(address.octets()).into()),
        Ok(std::net::IpAddr::V6(_)) => Err(unsupported(
            *arg_span,
            "`pton()` of an IPv6 address isn't supported yet",
        )),
        Err(_) => Err(Diagnostic::new(
            Code::TypeMismatch,
            *arg_span,
            format!("{text:?} isn't an IP address"),
        )),
    }
}

impl Checker<'_> {
    // Checks `strncmp(a, b, n)`, which compares the first `n` bytes of two
    // strings.
    fn strncmp(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [lhs, rhs, len] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`strncmp()` takes two strings and how many bytes to compare, as in `strncmp(comm, \"node\", 4)`",
            ));
        };
        let mut string = |expr: &ast::Expr| -> Result<TypedExpr, Diagnostic> {
            let typed = self.expr(expr)?;
            if !matches!(typed.ty, Type::Str { .. }) {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    expr.span,
                    format!("`strncmp()` compares strings, not {}", typed.ty.describe()),
                ));
            }
            Ok(typed)
        };
        let (lhs, rhs) = (string(lhs)?, string(rhs)?);
        let what = "how many bytes `strncmp()` compares";
        let typed = self.int_expr(len, what)?;
        let count = is_constant(&typed).then(|| evaluate::evaluate(&typed, &[]) as i64);
        let Some(count @ 1..) = count else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                len.span,
                format!("{what} must be a constant above 0"),
            ));
        };
        Ok((
            TypedExprKind::StrNcmp {
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                // Strings are never longer than this, and are followed by
                // zeros.
                len: (count as usize).min(MAX_STR_LEN),
            },
            Type::I64,
        ))
    }

    // Checks `pid(init)` or `pid(curr_ns)`, and the same for `tid`. These are
    // IDs in the initial PID namespace, like plain `pid`, or in scry's own.
    #[inline(never)]
    pub(super) fn id_in_namespace(
        &self,
        name: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let namespace = match args {
            [arg] => match &arg.kind {
                ExprKind::Ident(ns) if ns == "init" || ns == "curr_ns" => ns.as_str(),
                _ => "",
            },
            _ => "",
        };
        let builtin = match (name, namespace) {
            ("pid", "init") => Builtin::Pid,
            ("tid", "init") => Builtin::Tid,
            ("pid", "curr_ns") => Builtin::NsPid,
            ("tid", "curr_ns") => Builtin::NsTid,
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "`{name}()` takes `init` or `curr_ns`, the PID namespace to give the ID in"
                    ),
                ));
            }
        };
        if self.context.in_userspace() {
            return Err(Diagnostic::new(
                Code::Unsupported,
                span,
                format!(
                    "`{name}` describes the traced event, so BEGIN, END and interval blocks don't have it"
                ),
            ));
        }
        Ok((TypedExprKind::Builtin(builtin), Type::U64))
    }

    // Checks `bswap(x)`, which reverses the bytes of `x`. The number of bytes
    // comes from the type of `x`: the size of a cast, tracepoint field or
    // kernel member, and 8 for anything else.
    #[inline(never)]
    fn bswap(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`bswap()` takes one integer",
            ));
        };
        let operand = self.int_expr(arg, "`bswap()`'s argument")?;
        let width = match (&arg.kind, &operand.kind) {
            (
                ExprKind::Cast {
                    to: ast::CastType::Int { size, .. },
                    ..
                },
                _,
            ) => *size,
            (_, TypedExprKind::Arg { size, .. } | TypedExprKind::Load { size, .. }) => *size,
            _ => 8,
        };
        let ty = Type::Int { signed: false };
        if width == 1 {
            return Ok((operand.kind, ty));
        }
        Ok((
            TypedExprKind::Swap {
                operand: Box::new(operand),
                width,
            },
            ty,
        ))
    }

    // Checks `sizeof(struct NAME)`, `sizeof(u32)` or `sizeof(EXPR)`. The size
    // of a struct or kernel value comes from the kernel's types.
    #[inline(never)]
    pub(super) fn size_of(&mut self, args: &[ast::Expr], span: Span) -> Result<u64, Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`sizeof()` takes a type or a value, as in `sizeof(struct file)`",
            ));
        };
        if let ExprKind::StructType(name) = &arg.kind {
            let btf = self.btf(arg.span)?;
            let id = btf
                .struct_id(name)
                .ok_or_else(|| no_struct(name, arg.span))?;
            return Ok(btf.size(id).unwrap_or(0).into());
        }
        if let ExprKind::Ident(name) = &arg.kind
            && let Some(ast::CastType::Int { size, .. }) = ast::CastType::int(name)
        {
            return Ok(size.into());
        }
        if let Some(place) = self.kernel_place(arg)? {
            let btf = self.btf(arg.span)?;
            return Ok(btf.size(btf.resolve(place.ty)).unwrap_or(0).into());
        }
        let typed = self.expr(arg)?;
        Ok(match typed.ty {
            Type::Str { len } => len as u64,
            ty => ty.size().into(),
        })
    }

    // Checks `offsetof(struct NAME, member)`, which is the offset of a member
    // in bytes. The member can be inside others, as in
    // `offsetof(struct sock, __sk_common.skc_daddr)`.
    #[inline(never)]
    pub(super) fn offset_of(&self, args: &[ast::Expr], span: Span) -> Result<u64, Diagnostic> {
        let wrong = || {
            Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`offsetof()` takes a struct and a member, as in `offsetof(struct file, f_pos)`",
            )
        };
        let [struct_type, member] = args else {
            return Err(wrong());
        };
        let ExprKind::StructType(name) = &struct_type.kind else {
            return Err(wrong());
        };
        // The names in `a.b.c`, outermost first.
        let mut path = Vec::new();
        let mut at = member;
        loop {
            match &at.kind {
                ExprKind::Field {
                    base,
                    field,
                    arrow: false,
                } => {
                    path.push(field.as_str());
                    at = base;
                }
                ExprKind::Ident(field) => {
                    path.push(field.as_str());
                    break;
                }
                _ => {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        at.span,
                        "expected a member's name, or names joined by `.`",
                    ));
                }
            }
        }
        path.reverse();
        let btf = self.btf(span)?;
        let mut ty = btf
            .struct_id(name)
            .ok_or_else(|| no_struct(name, struct_type.span))?;
        let mut bits = 0;
        let mut within = format!("struct {name}");
        for field in path {
            let Some(found) = btf.member(ty, field) else {
                return Err(Diagnostic::new(
                    Code::UnknownName,
                    member.span,
                    format!("`{within}` has no member `{field}`"),
                ));
            };
            if found.bitfield_size != 0 {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    member.span,
                    format!("`{field}` is a bitfield, which has no byte offset"),
                ));
            }
            bits += found.bit_offset;
            ty = found.ty;
            within = btf.describe(ty);
        }
        Ok((bits / 8).into())
    }

    // Returns how many CPUs the target could have, for `ncpus`. This is
    // separate from `expr` to keep that function's frame small, because it
    // recurses for every level of an expression.
    #[inline(never)]
    pub(super) fn ncpus(&self, span: Span) -> Result<u64, Diagnostic> {
        self.target.possible_cpus().map_err(|why| {
            Diagnostic::new(
                Code::ProbeUnverified,
                span,
                format!("can't count the CPUs for `ncpus`: {why}"),
            )
        })
    }

    // Checks a call to a function that gives a value. This is separate from
    // `expr` to keep that function's frame small, because it recurses for
    // every level of an expression.
    #[inline(never)]
    pub(super) fn call(
        &mut self,
        expr: &ast::Expr,
        name: &str,
        args: &[ast::Expr],
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let span = expr.span;
        match name {
            "user_field" => self.user_field(args, span),
            "str" => self.read_str(args, span),
            "has_key" => self.has_key(args, span),
            "strncmp" => self.strncmp(args, span),
            "getopt" => self.getopt(args, span),
            "path" => self.path(args, span),
            "socket_cookie" => self.socket_cookie(args, span),
            "join" => self.join(args, span),
            "buf" => self.buf(args, span),
            "syscall" | "usym" => self.symbol_name(name, args, span),
            "ntop" => self.ntop(args, span),
            "strftime" => self.strftime(args, span),
            "kglobal" => self.kglobal(args, span),
            "len" => self.map_len(args, span),
            "bswap" => self.bswap(args, span),
            "sizeof" => Ok((TypedExprKind::Int(self.size_of(args, span)?), Type::U64)),
            "offsetof" => Ok((TypedExprKind::Int(self.offset_of(args, span)?), Type::U64)),
            "pton" => Ok((TypedExprKind::Int(pton(args, span)?), Type::U64)),
            "container_of" | "is_err" => Err(misplaced_type(expr)),
            "pid" | "tid" => self.id_in_namespace(name, args, span),
            _ if strings::STRING_FUNCTIONS.contains(&name) => {
                self.string_function(name, args, span)
            }
            _ if host::HOST_FUNCTIONS.contains(&name) => self.host_function(name, args, span),
            _ if AGGREGATES.contains(&name) => Err(aggregate_outside_assignment(name, span)),
            _ if STATEMENTS.contains(&name) => Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                format!("`{name}()` gives no value, so it must be a statement of its own"),
            )),
            _ => Err(Diagnostic::new(
                Code::UnknownFunction,
                span,
                format!("unknown function `{name}()`"),
            )
            .with_note(format!("the functions are {}", FUNCTIONS.join(", ")))),
        }
    }

    // Checks `join(args.argv)`, an array of string pointers.
    #[inline(never)]
    pub(super) fn join(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [ptr] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`join()` takes an array of string pointers, as in `join(args.argv)`",
            ));
        };
        let (ptr, user) = self.pointer(ptr, "join")?;
        Ok((
            TypedExprKind::Join {
                ptr: Box::new(ptr),
                user,
            },
            Type::Joined,
        ))
    }

    // Checks `ntop(x)`, which shows an IPv4 or IPv6 address.
    #[inline(never)]
    fn ntop(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`ntop()` takes an address as the kernel keeps it, as in `ntop(sk->__sk_common.skc_daddr)` or `ntop(args.daddr_v6)`",
            ));
        };
        let address = match self.bytes_of(arg, "ntop")? {
            // An array or struct, such as `u8 daddr_v6[16]` or a
            // `struct in6_addr`, which userspace shows as text.
            ByteSource::Bytes {
                from,
                len: len @ (4 | 16),
            } => {
                return Ok((
                    TypedExprKind::ReadBytes(from),
                    Type::Bytes { len, address: true },
                ));
            }
            ByteSource::Bytes { len, .. } => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    arg.span,
                    format!(
                        "`ntop()` takes a 4-byte IPv4 or 16-byte IPv6 address, but this is {len} bytes"
                    ),
                ));
            }
            ByteSource::Value(typed) => self.require_int(typed, "the argument of `ntop()`")?,
        };
        // The 32 bits of the address, which userspace shows as text.
        let mask = TypedExpr::uint(0xffff_ffff, address.span);
        Ok((
            TypedExprKind::Binary {
                op: BinaryOp::BitAnd,
                lhs: Box::new(address),
                rhs: Box::new(mask),
            },
            Type::Formatted(Formatted::Ipv4),
        ))
    }
}
