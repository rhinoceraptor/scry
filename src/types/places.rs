//! Values with a type from the kernel's BTF: where they are, and how
//! members are read through them.

use super::*;

// A value with a type from the kernel's BTF, and where it is.
pub(super) struct KernelPlace {
    pub(super) place: Location,
    pub(super) ty: crate::btf::TypeId,
    // Whether the place, and what a pointer there points to, is in user
    // memory: only when the script says so with `uptr()`.
    pub(super) user: bool,
}

pub(super) enum Location {
    // Already read, such as a register.
    Value(TypedExpr),
    // In memory, `offset` bytes past the address `ptr` gives.
    Memory {
        ptr: TypedExpr,
        offset: u32,
    },
    // A bitfield: `bits` bits, starting `shift` bits into the byte at
    // `offset` past `ptr`, counting from the least significant bit, as
    // little-endian machines lay them out.
    Bits {
        ptr: TypedExpr,
        offset: u32,
        shift: u32,
        bits: u32,
    },
}

impl KernelPlace {
    pub(super) fn value(field: &Field, ty: crate::btf::TypeId, span: Span) -> KernelPlace {
        let (kind, ty_) = field_value(field);
        KernelPlace {
            place: Location::Value(TypedExpr {
                kind,
                ty: ty_,
                span,
            }),
            ty,
            user: false,
        }
    }

    // The integer of `size` bytes at this place. Its signedness is left to
    // the caller.
    pub(super) fn load(self, size: u32, span: Span) -> TypedExpr {
        match self.place {
            Location::Value(value) => value,
            Location::Bits { .. } => unreachable!("bitfields are integers, read by finish_place"),
            Location::Memory { ptr, offset } => TypedExpr {
                kind: TypedExprKind::Load {
                    ptr: Box::new(ptr),
                    offset,
                    size,
                    user: self.user,
                },
                ty: Type::U64,
                span,
            },
        }
    }
}

// The bitfield of `bits` bits, `shift` bits into the byte at `offset` past
// `ptr`: the smallest load that covers it, then shifted down and masked,
// or shifted up and back down arithmetically when signed, which extends
// its sign.
fn read_bits(
    ptr: TypedExpr,
    offset: u32,
    shift: u32,
    bits: u32,
    signed: bool,
    user: bool,
    span: Span,
) -> (TypedExprKind, Type) {
    let size = [1, 2, 4, 8]
        .into_iter()
        .find(|size| size * 8 >= shift + bits)
        .expect("bitfields within 8 bytes are checked");
    let loaded = TypedExpr {
        kind: TypedExprKind::Load {
            ptr: Box::new(ptr),
            offset,
            size,
            user,
        },
        ty: Type::Int { signed },
        span,
    };
    let int = |value: u64| TypedExpr {
        kind: TypedExprKind::Int(value),
        ty: Type::U64,
        span,
    };
    let binary = |op, lhs: TypedExpr, rhs: TypedExpr| TypedExpr {
        kind: TypedExprKind::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        },
        ty: Type::Int { signed },
        span,
    };
    let value = if signed {
        let up = binary(BinaryOp::Shl, loaded, int(u64::from(64 - shift - bits)));
        binary(BinaryOp::Shr, up, int(u64::from(64 - bits)))
    } else {
        let down = binary(BinaryOp::Shr, loaded, int(u64::from(shift)));
        let mask = if bits == 64 {
            u64::MAX
        } else {
            (1 << bits) - 1
        };
        binary(BinaryOp::BitAnd, down, int(mask))
    };
    (value.kind, Type::Int { signed })
}

// An index, known when checking or only when the probe runs.
pub(super) enum Index {
    Constant(u64),
    Runtime(TypedExpr),
}

// The address of element `index`, of `size` bytes, in the array at `base`.
// With the array's length, an index past its end, or negative, gives 0
// instead, so reading the element gives 0 or an empty string. A pointer has
// no length, and is indexed as C does.
pub(super) fn element_address(
    base: TypedExpr,
    index: TypedExpr,
    size: u32,
    len: Option<u32>,
) -> TypedExpr {
    let span = index.span;
    let int = |value: u64| TypedExpr {
        kind: TypedExprKind::Int(value),
        ty: Type::U64,
        span,
    };
    let binary = |op, lhs: TypedExpr, rhs: TypedExpr| TypedExpr {
        kind: TypedExprKind::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        },
        ty: Type::U64,
        span,
    };
    // Unsigned, so a negative index is past the end too.
    let index = TypedExpr {
        ty: Type::U64,
        ..index
    };
    // The address is worked out from the index again, so the verifier can't
    // tell it was checked: masked to the array's size, rounded up to a power
    // of two, it can see it is small, which it needs for an offset from the
    // context. The check decides what is read.
    let masked = match len {
        Some(len) => binary(
            BinaryOp::BitAnd,
            index.clone(),
            int(u64::from(len).next_power_of_two() - 1),
        ),
        None => index.clone(),
    };
    let skip = match size {
        1 => masked,
        size => binary(BinaryOp::Mul, masked, int(size.into())),
    };
    let address = binary(BinaryOp::Add, base, skip);
    let Some(len) = len else {
        return address;
    };
    TypedExpr {
        kind: TypedExprKind::Cond {
            cond: Box::new(binary(BinaryOp::Lt, index, int(len.into()))),
            then: Box::new(address),
            otherwise: Box::new(int(0)),
        },
        ty: Type::U64,
        span,
    }
}

fn indirect_path(span: Span) -> Diagnostic {
    unsupported(
        span,
        "what `path()` is given has to come straight from the probe's arguments",
    )
    .with_note("such as `args.path`, or `args.file->f_path`: the kernel doesn't trust an address found any other way")
}

// Whether the members in `expr` are of a value given its type by a cast.
fn has_cast(expr: &ast::Expr) -> bool {
    match &expr.kind {
        ExprKind::Field { base, .. } => has_cast(base),
        ExprKind::Ident(_) => false,
        _ => true,
    }
}

// Whether `expr` is `retval` or a member reached from it.
fn from_retval(expr: &ast::Expr) -> bool {
    match &expr.kind {
        ExprKind::Field { base, .. } => from_retval(base),
        ExprKind::Ident(name) => name == "retval",
        _ => false,
    }
}

// Whether `ty` is a `struct sock_common`, or a struct whose first member is
// one or starts with one, as `struct sock` and `struct tcp_sock` do.
fn starts_with_sock(btf: &crate::btf::Btf, ty: crate::btf::TypeId) -> bool {
    use crate::btf::Kind;
    let Some(common) = btf.struct_id("sock_common") else {
        return false;
    };
    let mut ty = btf.resolve(ty);
    // Each is inside the last, so this ends, but BTF is the host's word.
    for _ in 0..16 {
        if ty == common {
            return true;
        }
        let Kind::Struct(composite) = btf.kind(ty) else {
            return false;
        };
        match btf.members(composite).first() {
            Some(first) if first.bit_offset == 0 => ty = btf.resolve(first.ty),
            _ => return false,
        }
    }
    false
}

// `ptr + offset`, as an address.
pub(super) fn offset_by(ptr: TypedExpr, offset: u32) -> TypedExpr {
    if offset == 0 {
        return ptr;
    }
    let span = ptr.span;
    TypedExpr {
        kind: TypedExprKind::Binary {
            op: BinaryOp::Add,
            lhs: Box::new(ptr),
            rhs: Box::new(TypedExpr {
                kind: TypedExprKind::Int(offset.into()),
                ty: Type::U64,
                span,
            }),
        },
        ty: Type::U64,
        span,
    }
}

// The value of an argument or return value, as an expression and its type.
pub(super) fn field_value(field: &Field) -> (TypedExprKind, Type) {
    let span = Span::new(0, 0);
    let int = || match field.kind {
        FieldKind::Int { size, signed } => (size, signed),
        FieldKind::Pointer => (8, false),
        _ => unreachable!("only tracepoint fields are char arrays or unsupported"),
    };
    match field.source {
        FieldSource::Context => {}
        FieldSource::Slot => {
            let (size, signed) = int();
            let context = TypedExpr {
                kind: TypedExprKind::Context,
                ty: Type::U64,
                span,
            };
            return (
                TypedExprKind::Load {
                    ptr: Box::new(context),
                    offset: field.offset,
                    size,
                    user: false,
                },
                Type::Int { signed },
            );
        }
        FieldSource::UserMemory { base, index, disp } => {
            let (size, signed) = int();
            let register = |offset| TypedExpr {
                kind: TypedExprKind::Arg { offset, size: 8 },
                ty: Type::U64,
                span,
            };
            let base = match base {
                Some(offset) => register(offset),
                None => TypedExpr {
                    kind: TypedExprKind::Int(0),
                    ty: Type::U64,
                    span,
                },
            };
            let base = match index {
                Some((index, scale)) => element_address(base, register(index), scale.into(), None),
                None => base,
            };
            return (
                TypedExprKind::Load {
                    ptr: Box::new(base),
                    // Added as a 32-bit immediate, so a negative
                    // displacement wraps back.
                    offset: disp as u32,
                    size,
                    user: true,
                },
                Type::Int { signed },
            );
        }
        FieldSource::Constant(value) => {
            let (_, signed) = int();
            return (TypedExprKind::Int(value as u64), Type::Int { signed });
        }
    }
    match field.kind {
        FieldKind::Int { size, signed } => (
            TypedExprKind::Arg {
                offset: field.offset,
                size,
            },
            Type::Int { signed },
        ),
        FieldKind::Pointer => (
            TypedExprKind::Arg {
                offset: field.offset,
                size: 8,
            },
            Type::U64,
        ),
        FieldKind::CharArray { len } => (
            TypedExprKind::CharArrayArg {
                offset: field.offset,
                len,
            },
            Type::Str { len: len as usize },
        ),
        FieldKind::DataLoc => (
            TypedExprKind::DataLocArg {
                offset: field.offset,
            },
            Type::Str {
                len: super::DEFAULT_STR_LEN,
            },
        ),
        FieldKind::Array { .. } | FieldKind::Unsupported(_) => {
            unreachable!("callers refuse these, and index arrays")
        }
    }
}

// A function argument or return value in a register at `offset` in the
// context, typed from BTF.
// What `expr` reads a pointer in kernel memory from, and how far into it.
fn pointer_at(expr: &TypedExpr) -> Option<(&TypedExprKind, u32)> {
    match &expr.kind {
        TypedExprKind::Load {
            ptr,
            offset,
            size: 8,
            user: false,
        } => Some((&ptr.kind, *offset)),
        _ => None,
    }
}

pub(super) fn btf_field(
    btf: &crate::btf::Btf,
    name: String,
    ty: crate::btf::TypeId,
    offset: u32,
) -> Field {
    use crate::btf::Kind;
    let kind = match btf.kind(btf.resolve(ty)) {
        Kind::Int { size, signed, .. } | Kind::Enum { size, signed, .. }
            if matches!(size, 1 | 2 | 4 | 8) =>
        {
            FieldKind::Int {
                size: *size,
                signed: *signed,
            }
        }
        Kind::Ptr { .. } => FieldKind::Pointer,
        Kind::Struct(_) | Kind::Union(_) => FieldKind::Unsupported("structs passed by value"),
        Kind::Float { .. } => FieldKind::Unsupported("floating-point values"),
        _ => FieldKind::Unsupported("values of this type"),
    };
    Field {
        name,
        c_type: btf.describe(ty),
        offset,
        kind,
        btf_type: Some(ty),
        source: FieldSource::Context,
    }
}

impl Checker<'_> {
    // The types of the block's probes: the kernel's, or for a function in
    // a module, its module's, which include the kernel's.
    pub(super) fn btf(&self, span: Span) -> Result<&crate::btf::Btf, Diagnostic> {
        let types = match self.probes.iter().find_map(|p| p.module.as_deref()) {
            Some(module) => self.target.module_btf(module),
            None => self.target.btf(),
        };
        types.map_err(|reason| {
            Diagnostic::new(
                Code::ProbeUnverified,
                span,
                format!("can't read the kernel's types: {reason}"),
            )
        })
    }

    // Only the layout comes from BTF. A user argument never becomes
    // a kernel pointer. Only scalar fields are supported.
    pub(super) fn user_field(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        use crate::btf::Kind;
        let [arg, structure, field] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`user_field()` takes a user pointer, struct name and field name",
            ));
        };
        let (ExprKind::Str(name), ExprKind::Str(member)) = (&structure.kind, &field.kind) else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "the struct and field names must be string literals",
            ));
        };
        let (ptr, user) = self.pointer(arg, "user_field")?;
        if !user {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                "`user_field()` needs a pointer to user memory",
            ));
        }
        let btf = self.btf(span)?;
        let id = btf.struct_id(name).ok_or_else(|| {
            Diagnostic::new(
                Code::UnknownName,
                structure.span,
                format!("the kernel's types have no `struct {name}`"),
            )
        })?;
        let found = btf.member(id, member).ok_or_else(|| {
            Diagnostic::new(
                Code::UnknownName,
                field.span,
                format!("`struct {name}` has no member `{member}`"),
            )
        })?;
        match btf.kind(btf.resolve(found.ty)) {
            Kind::Int { size, signed, .. } | Kind::Enum { size, signed, .. }
                if matches!(size, 1 | 2 | 4 | 8)
                    && found.bitfield_size == 0
                    && found.bit_offset.is_multiple_of(8) =>
            {
                Ok((
                    TypedExprKind::Load {
                        ptr: Box::new(ptr),
                        offset: found.bit_offset / 8,
                        size: *size,
                        user: true,
                    },
                    Type::Int { signed: *signed },
                ))
            }
            _ => Err(unsupported(
                field.span,
                "`user_field()` reads whole integer and enum fields of 1, 2, 4 or 8 bytes",
            )),
        }
    }

    // `path(p)` or `path(p, n)`: `p` is a `struct path`, or a pointer to
    // one. The kernel checks that it is one, and only knows that of what it
    // passed to the program itself.
    #[inline(never)]
    pub(super) fn path(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        use crate::btf::Kind;
        self.refuse_reads_in_userspace(span)?;
        let usage = |code, span| {
            Diagnostic::new(
                code,
                span,
                "`path()` takes a `struct path`, or a pointer to one, and an optional length, as in `path(args.file->f_path)`",
            )
        };
        let (arg, len) = match args {
            [arg] => (arg, DEFAULT_PATH_LEN),
            [arg, len] => match len.kind {
                ExprKind::Int(n) if (1..=MAX_STR_LEN as u64).contains(&n) => (arg, n as usize),
                _ => {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        len.span,
                        format!("the length must be a number from 1 to {MAX_STR_LEN}"),
                    ));
                }
            },
            _ => return Err(usage(Code::WrongArgCount, span)),
        };
        let iterator = self.probes.iter().all(|p| p.label.starts_with("iter:"));
        let trampoline =
            |p: &&ProbeArgs| p.label.starts_with("fentry:") || p.label.starts_with("fexit:");
        if let Some(probe) = self.probes.iter().find(|p| !iterator && !trampoline(p)) {
            return Err(unsupported(
                span,
                format!(
                    "`path()` only works in fentry, fexit and iter probes, not {}",
                    probe.what
                ),
            ));
        }
        if !self.target.has_d_path() {
            return Err(unsupported(span, "`path()` needs Linux 5.10 or later"));
        }
        if iterator && !super::iterators::has_path(self.btf(span)?) {
            return Err(unsupported(
                span,
                "`path()` in iter probes needs Linux 5.12 or later",
            ));
        }
        let Some(place) = self.kernel_place(arg)? else {
            return Err(usage(Code::TypeMismatch, arg.span));
        };
        let btf = self.btf(span)?;
        let is_path = |ty| {
            let ty = btf.resolve(ty);
            matches!(btf.kind(ty), Kind::Struct(_)) && btf.struct_id("path") == Some(ty)
        };
        let (ptr, offset) = match (btf.kind(btf.resolve(place.ty)), place.place) {
            (Kind::Ptr { to }, Location::Value(ptr)) if is_path(*to) => (ptr, 0),
            (Kind::Struct(_), Location::Memory { ptr, offset }) if is_path(place.ty) => {
                (ptr, offset)
            }
            (Kind::Ptr { to }, _) if is_path(*to) => return Err(indirect_path(arg.span)),
            _ => return Err(usage(Code::TypeMismatch, arg.span)),
        };
        if place.user || has_cast(arg) {
            return Err(indirect_path(arg.span));
        }
        // An iterator's program can follow one pointer from its argument,
        // for `args.vma->vm_file->f_path`: the kernel still knows its type.
        let (slot, through) = match pointer_at(&ptr) {
            Some((TypedExprKind::Context, slot)) => (slot, None),
            Some((_, member)) if iterator => {
                let TypedExprKind::Load { ptr, .. } = &ptr.kind else {
                    unreachable!("it is a load of a pointer");
                };
                match pointer_at(ptr) {
                    Some((TypedExprKind::Context, slot)) => (slot, Some(member)),
                    _ => return Err(indirect_path(arg.span)),
                }
            }
            _ => return Err(indirect_path(arg.span)),
        };
        Ok((
            TypedExprKind::Path {
                slot,
                through,
                offset,
            },
            Type::Str { len },
        ))
    }

    // `socket_cookie(sk)`: `sk` is a pointer to a `struct sock`, or to a struct
    // that starts with one. The kernel gives the socket a cookie if it has
    // none, without checking that the socket is still there, and the verifier
    // doesn't either. So this only takes sockets the traced function is using:
    // its arguments as it starts, and what it returns.
    #[inline(never)]
    pub(super) fn socket_cookie(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        use crate::btf::Kind;
        self.refuse_reads_in_userspace(span)?;
        let usage = |code, span| {
            Diagnostic::new(
                code,
                span,
                "`socket_cookie()` takes a pointer to a `struct sock`, as in `socket_cookie(args.sk)` or `socket_cookie(args.sock->sk)`",
            )
        };
        let [arg] = args else {
            return Err(usage(Code::WrongArgCount, span));
        };
        let read_only = "`sk->__sk_common.skc_cookie.counter` reads the cookie in any kernel probe, and is 0 if the socket has none yet";
        let trampoline =
            |p: &&ProbeArgs| p.label.starts_with("fentry:") || p.label.starts_with("fexit:");
        if let Some(probe) = self.probes.iter().find(|p| !trampoline(p)) {
            return Err(unsupported(
                span,
                format!(
                    "`socket_cookie()` only works in fentry and fexit probes, not {}",
                    probe.what
                ),
            )
            .with_note(read_only));
        }
        if !self.target.has_socket_cookie() {
            return Err(
                unsupported(span, "`socket_cookie()` needs Linux 5.12 or later")
                    .with_note(read_only),
            );
        }
        let Some(place) = self.kernel_place(arg)? else {
            return Err(usage(Code::TypeMismatch, arg.span));
        };
        let btf = self.btf(span)?;
        match btf.kind(btf.resolve(place.ty)) {
            Kind::Ptr { to } if starts_with_sock(btf, *to) => {}
            _ => return Err(usage(Code::TypeMismatch, arg.span)),
        }
        let indirect = || {
            unsupported(
                arg.span,
                "what `socket_cookie()` is given has to come straight from the probe",
            )
            .with_note("such as `args.sk`, `args.sock->sk` of a `struct socket`, or `retval`: the kernel writes to the socket if it has no cookie, so scry only passes it one that the function is using")
            .with_note(read_only)
        };
        if place.user || has_cast(arg) {
            return Err(indirect());
        }
        let (ptr, through) = match place.place {
            Location::Value(ptr) => (ptr, None),
            // A `struct socket` keeps its `sk` for as long as it is open. Other
            // structs can point to a socket that is gone.
            Location::Memory { ptr, offset } => {
                let ExprKind::Field {
                    base, arrow: true, ..
                } = &arg.kind
                else {
                    return Err(indirect());
                };
                let Some(base) = self.kernel_place(base)? else {
                    return Err(indirect());
                };
                let btf = self.btf(span)?;
                match btf.kind(btf.resolve(base.ty)) {
                    Kind::Ptr { to } if btf.struct_id("socket") == Some(btf.resolve(*to)) => {
                        (ptr, Some(offset))
                    }
                    _ => return Err(indirect()),
                }
            }
            Location::Bits { .. } => return Err(indirect()),
        };
        let Some((TypedExprKind::Context, slot)) = pointer_at(&ptr) else {
            return Err(indirect());
        };
        if !from_retval(arg) && self.probes.iter().any(|p| p.label.starts_with("fexit:")) {
            return Err(unsupported(
                arg.span,
                "`socket_cookie()` can't take a function's arguments in fexit probes: the function may have freed the socket",
            )
            .with_note("take the cookie in an fentry probe, and keep it for the fexit probe with `self->cookie = socket_cookie(...)`"));
        }
        self.warnings.push(
            Diagnostic::warning(
                Code::SocketCookie,
                span,
                "`socket_cookie()` changes sockets that have no cookie yet: the kernel gives them one",
            )
            .with_note("the cookie is an ID that stays until the socket is closed, and does nothing else; `ss -e` gives sockets one too"),
        );
        Ok((TypedExprKind::SocketCookie { slot, through }, Type::U64))
    }

    // Where `expr` is, if it has a kernel type: `args.NAME` of a kernel
    // function, `retval`, or a member reached from one of them. `None` for
    // anything else, such as a tracepoint's argument.
    pub(super) fn kernel_place(
        &mut self,
        expr: &ast::Expr,
    ) -> Result<Option<KernelPlace>, Diagnostic> {
        match &expr.kind {
            ExprKind::Field {
                base,
                field,
                arrow: false,
            } if matches!(&base.kind, ExprKind::Ident(b) if b == "args") => {
                let (found, _) = self.arg(base, field, expr.span)?;
                Ok(found
                    .btf_type
                    .map(|ty| KernelPlace::value(&found, ty, expr.span)))
            }
            ExprKind::Cast {
                to: ast::CastType::Struct(name),
                operand,
            } => {
                let pointer = self.int_expr(operand, "what is cast")?;
                let space = address_space(operand);
                if space.is_none() && self.probes.iter().any(|p| p.user_memory) {
                    return Err(unsupported(
                        expr.span,
                        "this probe's pointers are to user memory, but a cast reads kernel memory unless told otherwise",
                    )
                    .with_note(format!(
                        "say which with `(struct {name} *)uptr(...)` or `(struct {name} *)kptr(...)`"
                    )));
                }
                let btf = self.btf(expr.span)?;
                let Some(ty) = btf.pointer_to_struct(name) else {
                    return Err(Diagnostic::new(
                        Code::UnknownName,
                        expr.span,
                        format!("the kernel's types have no `struct {name} *`"),
                    ));
                };
                Ok(Some(KernelPlace {
                    place: Location::Value(pointer),
                    ty,
                    user: space == Some(true),
                }))
            }
            ExprKind::Ident(name)
                if name == "curtask" || TASK_BUILTINS.iter().any(|(n, _)| n == name) =>
            {
                if self.context.in_userspace() {
                    return Err(Diagnostic::new(
                        Code::Unsupported,
                        expr.span,
                        format!(
                            "`{name}` describes the traced event, so BEGIN, END and interval blocks don't have it"
                        ),
                    ));
                }
                let btf = self.btf(expr.span)?;
                let Some(ty) = btf.pointer_to_struct("task_struct") else {
                    return Err(Diagnostic::new(
                        Code::ProbeUnverified,
                        expr.span,
                        "the kernel's types have no `struct task_struct *`",
                    ));
                };
                let task = KernelPlace {
                    place: Location::Value(TypedExpr {
                        kind: TypedExprKind::Builtin(Builtin::CurTask),
                        ty: Type::U64,
                        span: expr.span,
                    }),
                    ty,
                    user: false,
                };
                let path = TASK_BUILTINS
                    .iter()
                    .find(|(n, _)| n == name)
                    .map_or(&[][..], |(_, path)| path);
                // Such as ppid, which is curtask->real_parent->tgid.
                let mut place = task;
                for member in path {
                    place = self.member(place, member, true, expr.span)?;
                }
                Ok(Some(place))
            }
            // `uptr(p)` of a pointer with a kernel type: the pointer is read
            // from where it was, and what it points to is in user memory.
            ExprKind::Call { name, args } if name == "uptr" || name == "kptr" => {
                let [arg] = args.as_slice() else {
                    return Ok(None);
                };
                let Some(place) = self.kernel_place(arg)? else {
                    return Ok(None);
                };
                let btf = self.btf(expr.span)?;
                if !matches!(
                    btf.kind(btf.resolve(place.ty)),
                    crate::btf::Kind::Ptr { .. }
                ) {
                    return Ok(None);
                }
                let ty = place.ty;
                Ok(Some(KernelPlace {
                    place: Location::Value(place.load(8, expr.span)),
                    ty,
                    user: name == "uptr",
                }))
            }
            ExprKind::Ident(name) if name == "retval" && !self.context.in_userspace() => {
                let found = self.retval_field(expr.span)?;
                Ok(found
                    .btf_type
                    .map(|ty| KernelPlace::value(&found, ty, expr.span)))
            }
            ExprKind::Field {
                base,
                field,
                arrow: false,
            } if self.kept_pointer(base, field, expr.span).is_some() => {
                Ok(self.kept_pointer(base, field, expr.span))
            }
            ExprKind::Field { base, field, arrow } => match self.kernel_place(base)? {
                Some(place) => self.member(place, field, *arrow, expr.span).map(Some),
                None => Ok(None),
            },
            ExprKind::Index { base, index } => match (self.kernel_place(base)?, &index[..]) {
                (Some(place), [index]) => self.element(place, index, expr.span).map(Some),
                (Some(_), _) => Err(one_index(expr.span)),
                (None, _) => Ok(None),
            },
            _ => Ok(None),
        }
    }

    // The member `name` of the struct or union at `place`, or of the one it
    // points to.
    pub(super) fn member(
        &self,
        place: KernelPlace,
        name: &str,
        arrow: bool,
        span: Span,
    ) -> Result<KernelPlace, Diagnostic> {
        use crate::btf::Kind;
        let btf = self.btf(span)?;
        let user = place.user;
        let ty = btf.resolve(place.ty);
        let (ptr, offset, composite) = match btf.kind(ty) {
            Kind::Ptr { to } => (place.load(8, span), 0, *to),
            Kind::Struct(_) | Kind::Union(_) if arrow => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "`->` needs a pointer, but this is `{}`; use `.`",
                        btf.describe(place.ty)
                    ),
                ));
            }
            Kind::Struct(_) | Kind::Union(_) => match place.place {
                Location::Memory { ptr, offset } => (ptr, offset, ty),
                Location::Value(_) | Location::Bits { .. } => {
                    unreachable!("structs passed by value are refused, and bitfields are integers")
                }
            },
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!("this is `{}`, which has no members", btf.describe(place.ty)),
                ));
            }
        };
        let outer = btf.resolve(composite);
        match btf.kind(outer) {
            Kind::Struct(_) | Kind::Union(_) => {}
            Kind::Fwd { .. } => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "`{}` isn't defined in this kernel's BTF, so its members are unknown",
                        btf.describe(outer)
                    ),
                ));
            }
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "this points to `{}`, which has no members",
                        btf.describe(composite)
                    ),
                ));
            }
        }
        let Some(found) = btf.member(outer, name) else {
            let mut names: Vec<&str> = match btf.kind(outer) {
                Kind::Struct(c) | Kind::Union(c) => btf
                    .members(c)
                    .iter()
                    .map(|m| btf.name(m.name))
                    .filter(|n| !n.is_empty())
                    .collect(),
                _ => Vec::new(),
            };
            let more = names.len() > 12;
            names.truncate(12);
            return Err(Diagnostic::new(
                Code::UnknownName,
                span,
                format!("`{}` has no member `{name}`", btf.describe(outer)),
            )
            .with_note(format!(
                "its members are {}{}",
                names.join(", "),
                if more { ", ..." } else { "" }
            )));
        };
        if found.bitfield_size != 0 || found.bit_offset % 8 != 0 {
            let bits = match found.bitfield_size {
                0 => btf.size(found.ty).unwrap_or(0) * 8,
                bits => bits,
            };
            let shift = found.bit_offset % 8;
            if bits == 0 || shift + bits > 64 {
                return Err(unsupported(
                    span,
                    format!("`{name}` is a bitfield spread over more than 8 bytes"),
                ));
            }
            return Ok(KernelPlace {
                place: Location::Bits {
                    ptr,
                    offset: offset + found.bit_offset / 8,
                    shift,
                    bits,
                },
                ty: found.ty,
                user,
            });
        }
        Ok(KernelPlace {
            place: Location::Memory {
                ptr,
                offset: offset + found.bit_offset / 8,
            },
            ty: found.ty,
            user,
        })
    }

    // Element `index` of the array at `place`, or of the memory it points
    // to.
    fn element(
        &mut self,
        place: KernelPlace,
        index: &ast::Expr,
        span: Span,
    ) -> Result<KernelPlace, Diagnostic> {
        use crate::btf::Kind;
        let index_span = index.span;
        let index = self.index(index)?;
        let btf = self.btf(span)?;
        let ty = btf.resolve(place.ty);
        let (elem, len) = match btf.kind(ty) {
            Kind::Array { elem, len } => (*elem, Some(*len)),
            Kind::Ptr { to } => (*to, None),
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "this is `{}`, which can't be indexed",
                        btf.describe(place.ty)
                    ),
                ));
            }
        };
        if let (Some(len), Index::Constant(i)) = (len, &index)
            && *i >= u64::from(len)
        {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                index_span,
                format!(
                    "`{}` has {len} elements, so the index must be below {len}",
                    btf.describe(place.ty)
                ),
            ));
        }
        let size = btf.size(elem).filter(|&s| s > 0).ok_or_else(|| {
            Diagnostic::new(
                Code::TypeMismatch,
                span,
                format!(
                    "elements of `{}` have no size, so it can't be indexed",
                    btf.describe(place.ty)
                ),
            )
        })?;
        let user = place.user;
        let (ptr, offset) = match (len, place.place) {
            (None, place) => (KernelPlace { place, ty, user }.load(8, span), 0),
            (Some(_), Location::Memory { ptr, offset }) => (ptr, offset),
            (Some(_), Location::Value(_) | Location::Bits { .. }) => {
                unreachable!("arrays aren't passed in registers")
            }
        };
        let i = match index {
            Index::Constant(i) => i,
            // Worked out when the probe runs: the element's address, which
            // is 0 past an array's end, so reading it gives 0.
            Index::Runtime(index) => {
                let ptr = element_address(offset_by(ptr, offset), index, size, len);
                return Ok(KernelPlace {
                    place: Location::Memory { ptr, offset: 0 },
                    ty: elem,
                    user,
                });
            }
        };
        let skip = u32::try_from(i)
            .ok()
            .and_then(|i| i.checked_mul(size))
            .ok_or_else(|| {
                Diagnostic::new(Code::TypeMismatch, index_span, "this index is too large")
            })?;
        let offset = offset.checked_add(skip).ok_or_else(|| {
            Diagnostic::new(Code::TypeMismatch, index_span, "this index is too large")
        })?;
        Ok(KernelPlace {
            place: Location::Memory { ptr, offset },
            ty: elem,
            user,
        })
    }

    // An index: a constant, which must be from 0, or an integer worked out
    // when the probe runs.
    pub(super) fn index(&mut self, index: &ast::Expr) -> Result<Index, Diagnostic> {
        let mut typed = self.int_expr(index, "an index")?;
        if is_constant(&typed) {
            typed.kind = TypedExprKind::Int(evaluate::evaluate(&typed, &[]));
        }
        match typed.kind {
            TypedExprKind::Int(i) if typed.ty.is_signed() && (i as i64) < 0 => Err(
                Diagnostic::new(Code::TypeMismatch, index.span, "an index must be from 0"),
            ),
            TypedExprKind::Int(i) => Ok(Index::Constant(i)),
            _ => Ok(Index::Runtime(typed)),
        }
    }

    // BEGIN, END and interval blocks run in scry itself, not in the kernel,
    // so they have no memory to read through a pointer.
    pub(super) fn refuse_reads_in_userspace(&self, span: Span) -> Result<(), Diagnostic> {
        if self.context.in_userspace() {
            return Err(unsupported(
                span,
                "BEGIN, END and interval blocks can't read the kernel's or a process's memory; read it in a probe",
            ));
        }
        Ok(())
    }

    // Reads the value at `place`: an integer, a pointer (as an address) or
    // a `char` array (as a string).
    pub(super) fn finish_place(
        &self,
        place: KernelPlace,
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        use crate::btf::Kind;
        if !matches!(place.place, Location::Value(_)) {
            self.refuse_reads_in_userspace(span)?;
        }
        let btf = self.btf(span)?;
        let ty = btf.resolve(place.ty);
        if let Location::Bits {
            ptr,
            offset,
            shift,
            bits,
        } = place.place
        {
            let signed = match btf.kind(ty) {
                Kind::Int { signed, .. } | Kind::Enum { signed, .. } => *signed,
                _ => false,
            };
            return Ok(read_bits(
                ptr, offset, shift, bits, signed, place.user, span,
            ));
        }
        let (size, signed) = match btf.kind(ty) {
            Kind::Int { size, signed, .. } | Kind::Enum { size, signed, .. }
                if matches!(size, 1 | 2 | 4 | 8) =>
            {
                (*size, *signed)
            }
            Kind::Ptr { .. } => (8, false),
            Kind::Array { elem, len }
                if matches!(btf.kind(btf.resolve(*elem)), Kind::Int { size: 1, .. }) =>
            {
                let Location::Memory { ptr, offset } = place.place else {
                    unreachable!("arrays aren't passed in registers")
                };
                let len = (*len as usize).clamp(1, MAX_STR_LEN);
                let ptr = offset_by(ptr, offset);
                return Ok((
                    TypedExprKind::ReadStr {
                        ptr: Box::new(ptr),
                        user: place.user,
                    },
                    Type::Str { len },
                ));
            }
            Kind::Struct(c) | Kind::Union(c) => {
                let first = btf
                    .members(c)
                    .iter()
                    .map(|m| btf.name(m.name))
                    .find(|n| !n.is_empty())
                    .unwrap_or("member");
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "this is `{}`; pick a member, as in `.{first}`",
                        btf.describe(place.ty)
                    ),
                ));
            }
            _ => {
                return Err(unsupported(
                    span,
                    format!(
                        "values of type `{}` aren't supported yet",
                        btf.describe(place.ty)
                    ),
                ));
            }
        };
        let typed = place.load(size, span);
        Ok((typed.kind, Type::Int { signed }))
    }
}

// Whether the address `name()` gives is in user memory, for the functions
// that say.
pub(super) fn address_space_of(name: &str) -> Option<bool> {
    match name {
        "uptr" | "uaddr" => Some(true),
        "kptr" | "kaddr" => Some(false),
        _ => None,
    }
}

// Whether `expr` says it is an address in user memory, or in the kernel's,
// by the function it comes from. Adding to one, or casting it to an integer
// as `container_of()` does, keeps it, and a pointer read through one is
// taken to be in the same memory.
fn address_space(expr: &ast::Expr) -> Option<bool> {
    match &expr.kind {
        ExprKind::Call { name, .. } => address_space_of(name),
        ExprKind::Binary {
            op: BinaryOp::Add | BinaryOp::Sub,
            lhs: inner,
            ..
        }
        | ExprKind::Cast { operand: inner, .. }
        | ExprKind::Field { base: inner, .. }
        | ExprKind::Index { base: inner, .. } => address_space(inner),
        _ => None,
    }
}

// An array or pointer indexed with more than one index.
pub(super) fn one_index(span: Span) -> Diagnostic {
    Diagnostic::new(
        Code::TypeMismatch,
        span,
        "an array or pointer takes one index; only a pair's open start, as in `read[tid, func]`, takes more",
    )
}

/// What a probe computes to tell apart the programs a process ID has run,
/// for user stacks and addresses: `runtime::stacks::identity` of the
/// process's start time, in the clock ticks of `/proc/PID/stat`, and the
/// start of its code. `None` if the kernel's types lack a field it reads,
/// and then user stacks are named by process ID alone.
pub(super) fn image_identity(target: &dyn Target) -> Option<TypedExpr> {
    let btf = target.btf().ok()?;
    let task = btf.struct_id("task_struct")?;
    let mm = btf.struct_id("mm_struct")?;
    // The byte offset of a member of 8 bytes, like each of these.
    let offset = |id, name| {
        let found = btf.member(id, name)?;
        let whole = found.bitfield_size == 0 && found.bit_offset % 8 == 0;
        (whole && btf.size(btf.resolve(found.ty)) == Some(8)).then_some(found.bit_offset / 8)
    };
    let (leader, start, mm_field, code) = (
        offset(task, "group_leader")?,
        offset(task, "start_boottime")?,
        offset(task, "mm")?,
        offset(mm, "start_code")?,
    );
    let span = Span::new(0, 0);
    let int = |kind| TypedExpr {
        kind,
        ty: Type::U64,
        span,
    };
    // A read that faults, as through a kernel thread's null `mm`, gives 0.
    let load = |ptr, offset| {
        int(TypedExprKind::Load {
            ptr: Box::new(ptr),
            offset,
            size: 8,
            user: false,
        })
    };
    let binary = |op, lhs, rhs| {
        int(TypedExprKind::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        })
    };
    let current = || int(TypedExprKind::Builtin(Builtin::CurTask));
    // /proc counts the thread group leader's start, which an exec from
    // another thread takes over.
    let ticks = binary(
        BinaryOp::Div,
        load(load(current(), leader), start),
        int(TypedExprKind::Int(1_000_000_000 / crate::arch::USER_HZ)),
    );
    let start_code = load(load(current(), mm_field), code);
    let folded = binary(
        BinaryOp::BitXor,
        start_code.clone(),
        binary(BinaryOp::Shr, start_code, int(TypedExprKind::Int(32))),
    );
    Some(binary(BinaryOp::BitXor, ticks, folded))
}
