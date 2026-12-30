//! Expressions whose value is an integer.

use super::*;

impl Lower<'_> {
    // Evaluates an integer expression into r0.
    pub(super) fn expr(&mut self, expr: &TypedExpr) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(expr.span);
        match &expr.kind {
            TypedExprKind::Int(value) => self.load_const(Reg::R0, *value),
            TypedExprKind::Cond {
                cond,
                then,
                otherwise,
            } => {
                let (other_side, end) = (self.b.label(), self.b.label());
                self.expr(cond)?;
                self.b
                    .jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), other_side);
                self.expr(then)?;
                self.b.jump(end);
                self.b.bind(other_side);
                self.expr(otherwise)?;
                self.b.bind(end);
            }
            TypedExprKind::Str(_) => unreachable!("a string isn't an integer"),
            TypedExprKind::Tuple(_) => unreachable!("a tuple isn't an integer"),
            TypedExprKind::Element { tuple, index } => {
                // If the key is missing, 0 is left in r0.
                let missing = self.b.label();
                let (src, off, _) = self.element(tuple, *index, missing)?;
                self.load_u64(Reg::R0, src, off);
                self.b.bind(missing);
            }
            TypedExprKind::Var(var) => self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R0,
                src: Reg::R7,
                off: self.vars[*var],
            }),
            TypedExprKind::Builtin(Builtin::Pid) => {
                // The tgid is in the upper 32 bits.
                self.b
                    .emit(Insn::Call(BpfHelperFunction::GetCurrentPidTgid));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            TypedExprKind::Builtin(Builtin::KStack | Builtin::UStack) => {
                unreachable!("stacks are only map keys, which `write_values` writes")
            }
            TypedExprKind::Builtin(Builtin::Cpu) => {
                self.b
                    .emit(Insn::Call(BpfHelperFunction::GetSmpProcessorId));
            }
            TypedExprKind::Builtin(Builtin::Rand) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetPrandomU32));
            }
            TypedExprKind::Builtin(Builtin::NumaId) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetNumaNodeId));
            }
            TypedExprKind::Builtin(Builtin::Jiffies) => {
                self.b.emit(Insn::Call(BpfHelperFunction::Jiffies64));
            }
            TypedExprKind::MapRead { map, keys } => self.read_map(*map, keys, expr.span, false)?,
            TypedExprKind::HasKey { map, keys } => self.read_map(*map, keys, expr.span, true)?,
            TypedExprKind::StrNcmp { lhs, rhs, len } => {
                self.compare_strings(false, lhs, rhs, Some(*len), expr.span)?
            }
            TypedExprKind::StrLen(string) => self.string_length(string, expr.span)?,
            TypedExprKind::StrSearch {
                haystack,
                needle,
                index,
            } => self.search(haystack, needle, *index, expr.span)?,
            TypedExprKind::Avenrun(_) => unreachable!("kglobal() is only in userspace blocks"),
            TypedExprKind::MapLen { .. } => unreachable!("len() is only in userspace blocks"),
            TypedExprKind::MapStat { .. } => {
                unreachable!("aggregates are only read in userspace blocks")
            }
            TypedExprKind::Builtin(Builtin::Nsecs) => {
                self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
            }
            TypedExprKind::Builtin(Builtin::Elapsed) => {
                // Subtract the start time written by the runtime from `nsecs`.
                // The result is 0 if the lookup somehow fails.
                let start = self.start.expect("a start map when elapsed is used");
                let missing = self.b.label();
                let done = self.b.label();
                self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
                let slot = self.push_temp(expr.span)?;
                self.store_u64(Reg::R10, slot, Reg::R0);
                self.lookup_array(start, 0);
                self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
                self.b.emit(Insn::Load {
                    size: Size::U64,
                    dst: Reg::R1,
                    src: Reg::R0,
                    off: 0,
                });
                self.b.emit(Insn::Load {
                    size: Size::U64,
                    dst: Reg::R0,
                    src: Reg::R10,
                    off: slot,
                });
                self.alu(AluOp::Sub, Reg::R0, Operand::Reg(Reg::R1));
                self.b.jump(done);
                self.b.bind(missing);
                self.mov(Reg::R0, Operand::Imm(0));
                self.b.bind(done);
                self.temps -= 1;
            }
            TypedExprKind::OpenStart { pair, keys, part } => {
                let (missing, done) = (self.b.label(), self.b.label());
                self.find_open_start(*pair, keys, expr.span, missing)?;
                self.b.set_span(expr.span);
                match part {
                    StartPart::Open => self.mov(Reg::R0, Operand::Imm(1)),
                    StartPart::Kept(index) => {
                        let (_, off) = self.pairs[*pair].value.fields[index + 1];
                        self.load_u64(Reg::R0, Reg::R0, off as i16);
                    }
                    StartPart::Ns => {
                        // Keep the start time on the stack during the helper
                        // call.
                        let slot = self.push_temp(expr.span)?;
                        self.load_u64(Reg::R1, Reg::R0, 0);
                        self.store_u64(Reg::R10, slot, Reg::R1);
                        self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
                        self.load_u64(Reg::R1, Reg::R10, slot);
                        self.alu(AluOp::Sub, Reg::R0, Operand::Reg(Reg::R1));
                        self.temps -= 1;
                    }
                }
                self.b.jump(done);
                self.b.bind(missing);
                self.mov(Reg::R0, Operand::Imm(0));
                self.b.bind(done);
            }
            TypedExprKind::Builtin(Builtin::Uid) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetCurrentUidGid));
                self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(32));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            TypedExprKind::Builtin(Builtin::Gid) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetCurrentUidGid));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            TypedExprKind::Builtin(Builtin::Cgroup) => {
                self.b
                    .emit(Insn::Call(BpfHelperFunction::GetCurrentCgroupId));
            }
            TypedExprKind::Builtin(Builtin::CurTask) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetCurrentTask));
            }
            TypedExprKind::Builtin(Builtin::Func) => {
                unreachable!("the checker replaces func with a string")
            }
            TypedExprKind::Builtin(builtin @ (Builtin::NsPid | Builtin::NsTid)) => {
                self.id_in_namespace(*builtin == Builtin::NsPid, expr.span)?
            }
            TypedExprKind::Builtin(Builtin::Cpid) => {
                unreachable!("fill_cpid replaces cpid with the command's process ID")
            }
            TypedExprKind::Builtin(Builtin::Tid) => {
                // The kernel's pid is in the lower 32 bits. Shift up and back
                // down to clear the rest, because an `and` immediate of
                // 0xffffffff would be sign-extended to all ones.
                self.b
                    .emit(Insn::Call(BpfHelperFunction::GetCurrentPidTgid));
                self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(32));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            TypedExprKind::Arg { offset, size } => {
                let size_kind = match size {
                    8 => Size::U64,
                    4 => Size::U32,
                    2 => Size::U16,
                    _ => Size::U8,
                };
                // Loads zero-extend, so sign-extend signed values of less than
                // 8 bytes by shifting them to the top and back.
                self.b.emit(Insn::Load {
                    size: size_kind,
                    dst: Reg::R0,
                    src: Reg::R6,
                    off: *offset as i16,
                });
                if expr.ty.is_signed() && *size < 8 {
                    let shift = 64 - 8 * *size as i32;
                    self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(shift));
                    self.alu(AluOp::Arsh, Reg::R0, Operand::Imm(shift));
                }
            }
            TypedExprKind::Context => self.mov(Reg::R0, Operand::Reg(Reg::R6)),
            TypedExprKind::Load {
                ptr,
                offset,
                size,
                user,
            } => {
                // bpf_probe_read_kernel(slot, size, ptr + offset), or the
                // version for user memory. If the read faults, the helper
                // zeroes the slot, so the value is 0.
                self.expr(ptr)?;
                self.b.set_span(expr.span);
                let slot = self.push_temp(expr.span)?;
                self.mov(Reg::R3, Operand::Reg(Reg::R0));
                if *offset != 0 {
                    self.alu(AluOp::Add, Reg::R3, Operand::Imm(*offset as i32));
                }
                self.mov(Reg::R1, Operand::Reg(Reg::R10));
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(slot.into()));
                self.mov(Reg::R2, Operand::Imm(*size as i32));
                self.b.emit(Insn::Call(if *user {
                    BpfHelperFunction::ProbeReadUser
                } else {
                    BpfHelperFunction::ProbeReadKernel
                }));
                self.b.emit(Insn::Load {
                    size: size_of_bytes(*size),
                    dst: Reg::R0,
                    src: Reg::R10,
                    off: slot,
                });
                self.temps -= 1;
                if expr.ty.is_signed() && *size < 8 {
                    let shift = 64 - 8 * *size as i32;
                    self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(shift));
                    self.alu(AluOp::Arsh, Reg::R0, Operand::Imm(shift));
                }
            }
            TypedExprKind::SocketCookie { slot, through } => self.socket_cookie(*slot, *through),
            TypedExprKind::Builtin(Builtin::Comm)
            | TypedExprKind::CharArrayArg { .. }
            | TypedExprKind::DataLocArg { .. }
            | TypedExprKind::StrConcat { .. }
            | TypedExprKind::Path { .. }
            | TypedExprKind::Join { .. }
            | TypedExprKind::ReadPrefix { .. }
            | TypedExprKind::ReadBytes(_)
            | TypedExprKind::ReadStr { .. } => {
                unreachable!("the type checker keeps strings out of integer expressions")
            }
            TypedExprKind::Builtin(Builtin::Probe) => {
                unreachable!("the type checker replaces `probe` with its name")
            }
            TypedExprKind::Unary { op, operand } => {
                self.expr(operand)?;
                match op {
                    UnaryOp::Neg => self.b.emit(Insn::Neg64 { dst: Reg::R0 }),
                    UnaryOp::BitNot => self.alu(AluOp::Xor, Reg::R0, Operand::Imm(-1)),
                    UnaryOp::Not => {
                        self.mov(Reg::R1, Operand::Reg(Reg::R0));
                        self.set_if(JmpOp::Eq, Reg::R1, Operand::Imm(0));
                    }
                }
            }
            TypedExprKind::Swap { operand, width } => {
                self.expr(operand)?;
                let width = match width {
                    2 => SwapWidth::U16,
                    4 => SwapWidth::U32,
                    _ => SwapWidth::U64,
                };
                self.b.emit(Insn::Swap {
                    dst: Reg::R0,
                    width,
                });
            }
            TypedExprKind::Binary { op, lhs, rhs } => self.binary(*op, lhs, rhs, expr.span)?,
        }
        self.b.set_span(previous);
        Ok(())
    }

    pub(super) fn binary(
        &mut self,
        op: BinaryOp,
        lhs: &TypedExpr,
        rhs: &TypedExpr,
        span: Span,
    ) -> Result<(), Diagnostic> {
        if !lhs.ty.is_int() {
            return self.compare_strings(op == BinaryOp::Eq, lhs, rhs, None, span);
        }
        // `&&` and `||` skip the right side if the left side decides the
        // result.
        if let BinaryOp::And | BinaryOp::Or = op {
            let (decided, decided_value) = match op {
                BinaryOp::And => (JmpOp::Eq, 0),
                _ => (JmpOp::Ne, 1),
            };
            let short = self.b.label();
            let end = self.b.label();
            self.expr(lhs)?;
            self.b.jump_if(decided, Reg::R0, Operand::Imm(0), short);
            self.expr(rhs)?;
            self.b.jump_if(decided, Reg::R0, Operand::Imm(0), short);
            self.mov(Reg::R0, Operand::Imm(1 - decided_value));
            self.b.jump(end);
            self.b.bind(short);
            self.mov(Reg::R0, Operand::Imm(decided_value));
            self.b.bind(end);
            return Ok(());
        }

        // Evaluate the left side and save it on the stack. Then evaluate the
        // right side, and load the left side back into r1.
        self.expr(lhs)?;
        let slot = self.push_temp(span)?;
        self.store_u64(Reg::R10, slot, Reg::R0);
        self.expr(rhs)?;
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: Reg::R1,
            src: Reg::R10,
            off: slot,
        });
        self.temps -= 1;

        let signed = operation_is_signed(op, lhs.ty, rhs.ty);
        let alu = match op {
            BinaryOp::Add => AluOp::Add,
            BinaryOp::Sub => AluOp::Sub,
            BinaryOp::Mul => AluOp::Mul,
            BinaryOp::Div | BinaryOp::Mod if signed => {
                self.signed_divide(op);
                return Ok(());
            }
            BinaryOp::Div => AluOp::Div,
            BinaryOp::Mod => AluOp::Mod,
            BinaryOp::Shl => AluOp::Lsh,
            BinaryOp::Shr if signed => AluOp::Arsh,
            BinaryOp::Shr => AluOp::Rsh,
            BinaryOp::BitAnd => AluOp::And,
            BinaryOp::BitOr => AluOp::Or,
            BinaryOp::BitXor => AluOp::Xor,
            comparison => {
                let jmp = match (comparison, signed) {
                    (BinaryOp::Eq, _) => JmpOp::Eq,
                    (BinaryOp::Ne, _) => JmpOp::Ne,
                    (BinaryOp::Lt, false) => JmpOp::Lt,
                    (BinaryOp::Le, false) => JmpOp::Le,
                    (BinaryOp::Gt, false) => JmpOp::Gt,
                    (BinaryOp::Ge, false) => JmpOp::Ge,
                    (BinaryOp::Lt, true) => JmpOp::Slt,
                    (BinaryOp::Le, true) => JmpOp::Sle,
                    (BinaryOp::Gt, true) => JmpOp::Sgt,
                    (BinaryOp::Ge, true) => JmpOp::Sge,
                    _ => unreachable!("{comparison:?} handled above"),
                };
                self.mov(Reg::R2, Operand::Reg(Reg::R0));
                self.set_if(jmp, Reg::R1, Operand::Reg(Reg::R2));
                return Ok(());
            }
        };
        self.alu(alu, Reg::R1, Operand::Reg(Reg::R0));
        self.mov(Reg::R0, Operand::Reg(Reg::R1));
        Ok(())
    }

    // Sets r0 to r1 / r0 or r1 % r0, signed and rounded toward zero as in C.
    //
    // eBPF only has signed division since Linux 6.6, so this divides the
    // magnitudes and then fixes the sign. Dividing by zero gives 0, and `%` by
    // zero gives the dividend, which matches eBPF's unsigned division.
    // `i64::MIN / -1` wraps to `i64::MIN`.
    fn signed_divide(&mut self, op: BinaryOp) {
        // r2 records whether to negate the result. The sign of a quotient
        // depends on both sides, and that of a remainder only on the dividend.
        let is_div = op == BinaryOp::Div;
        self.mov(Reg::R2, Operand::Imm(0));
        self.make_positive(Reg::R1, true);
        self.make_positive(Reg::R0, is_div);
        let alu = if is_div { AluOp::Div } else { AluOp::Mod };
        self.alu(alu, Reg::R1, Operand::Reg(Reg::R0));
        let done = self.b.label();
        self.b.jump_if(JmpOp::Eq, Reg::R2, Operand::Imm(0), done);
        self.b.emit(Insn::Neg64 { dst: Reg::R1 });
        self.b.bind(done);
        self.mov(Reg::R0, Operand::Reg(Reg::R1));
    }

    // Negates `reg` if it is negative, in which case it also flips r2 if
    // `flip` is set.
    fn make_positive(&mut self, reg: Reg, flip: bool) {
        let positive = self.b.label();
        self.b.jump_if(JmpOp::Sge, reg, Operand::Imm(0), positive);
        self.b.emit(Insn::Neg64 { dst: reg });
        if flip {
            self.alu(AluOp::Xor, Reg::R2, Operand::Imm(1));
        }
        self.b.bind(positive);
    }

    // Reads the cookie of a socket into r0. The context's value at `slot`
    // points to the socket. If `through` is given, it instead points to a
    // struct that has a pointer to the socket at that offset. The pointers are
    // loaded directly, as for `path()`, so that the verifier knows their
    // types.
    pub(super) fn socket_cookie(&mut self, slot: u32, through: Option<u32>) {
        self.load_u64(Reg::R1, Reg::R6, slot as i16);
        if let Some(through) = through {
            // The kernel makes this load return 0 if the address is bad.
            self.load_u64(Reg::R1, Reg::R1, through as i16);
        }
        // The verifier accepts a function's arguments and return value here,
        // but the helper follows the pointer without checking it. So skip the
        // call for null and for errors returned as pointers, which are the
        // last 4095 addresses.
        let (failed, done) = (self.b.label(), self.b.label());
        self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), failed);
        self.b
            .jump_if(JmpOp::Ge, Reg::R1, Operand::Imm(-4095), failed);
        self.b.emit(Insn::Call(BpfHelperFunction::GetSocketCookie));
        self.b.jump(done);
        self.b.bind(failed);
        self.mov(Reg::R0, Operand::Imm(0));
        self.b.bind(done);
    }

    // Sets r0 to 1 if `dst op src`, otherwise 0.
    fn set_if(&mut self, op: JmpOp, dst: Reg, src: Operand) {
        let end = self.b.label();
        self.mov(Reg::R0, Operand::Imm(1));
        self.b.jump_if(op, dst, src, end);
        self.mov(Reg::R0, Operand::Imm(0));
        self.b.bind(end);
    }
}
