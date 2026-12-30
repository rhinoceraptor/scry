//! Writing values to the scratch buffer, as parts of keys, records and tuples.

use super::*;

impl Lower<'_> {
    // Returns the layout of the tuple `expr`. A variable or map is laid out
    // for the widest of all the tuples assigned to it, which can be wider than
    // the type of the expression itself.
    pub(super) fn tuple_layout(&self, expr: &TypedExpr) -> KeyLayout {
        let ty = match &expr.kind {
            TypedExprKind::Var(var) => self.var_types[*var],
            TypedExprKind::MapRead { map, .. } => match self.maps[map.0].info.value {
                MapValue::Tuple(elements) => Type::Tuple(elements),
                other => unreachable!("{other:?} isn't a tuple"),
            },
            _ => expr.ty,
        };
        let Type::Tuple(elements) = ty else {
            unreachable!("{ty:?} isn't a tuple")
        };
        KeyLayout::new(elements)
    }

    // Writes the tuple `value` into scratch at `off`, laid out as in `layout`.
    // The caller has zeroed the space. A tuple from a variable or map is
    // copied element by element, because the space for its strings can be a
    // different size.
    pub(super) fn tuple(
        &mut self,
        value: &TypedExpr,
        off: i16,
        layout: &KeyLayout,
    ) -> Result<(), Diagnostic> {
        self.b.set_span(value.span);
        match &value.kind {
            TypedExprKind::Tuple(items) => self.write_values(off, layout, items, value.span)?,
            TypedExprKind::Var(var) => {
                let from = self.tuple_layout(value);
                self.copy_tuple(Reg::R7, self.vars[*var], &from, off, layout);
            }
            TypedExprKind::MapRead { map, keys } => {
                // If the key isn't in the map, the space stays zeroed, which
                // reads as zeros and empty strings.
                let from = self.tuple_layout(value);
                let missing = self.b.label();
                self.lookup_key(*map, keys, value.span)?;
                self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
                self.copy_tuple(Reg::R0, 0, &from, off, layout);
                self.b.bind(missing);
            }
            other => unreachable!("{other:?} isn't a tuple"),
        }
        Ok(())
    }

    // Copies a tuple laid out as in `from`, at `src` + `src_off`, into scratch
    // at `off`, laid out as in `to`. Strings are zero after their NUL, so this
    // copies whole words, as many as fit in both spaces.
    fn copy_tuple(&mut self, src: Reg, src_off: i16, from: &KeyLayout, off: i16, to: &KeyLayout) {
        for (&(from_ty, from_off), &(to_ty, to_off)) in from.fields.iter().zip(&to.fields) {
            let words = from_ty.size().min(to_ty.size());
            for done in (0..words as i16).step_by(8) {
                self.load_u64(Reg::R1, src, src_off + from_off as i16 + done);
                self.store_u64(Reg::R7, off + to_off as i16 + done, Reg::R1);
            }
        }
    }

    // Copies `size` bytes within scratch. `size` is a multiple of 8.
    pub(super) fn copy_words(&mut self, src: Reg, from: i16, off: i16, size: u32) {
        for done in (0..size as i16).step_by(8) {
            self.load_u64(Reg::R1, src, from + done);
            self.store_u64(Reg::R7, off + done, Reg::R1);
        }
    }

    // Finds element `index` of a tuple in a variable or map. Returns its
    // register and offset, and its type in the tuple's layout. For a map, this
    // looks up the entry, leaves the address of its value in r0, and jumps to
    // `missing` if the key isn't there.
    pub(super) fn element(
        &mut self,
        tuple: &TypedExpr,
        index: usize,
        missing: Label,
    ) -> Result<(Reg, i16, Type), Diagnostic> {
        let layout = self.tuple_layout(tuple);
        let (ty, off) = layout.fields[index];
        match &tuple.kind {
            TypedExprKind::Var(var) => Ok((Reg::R7, self.vars[*var] + off as i16, ty)),
            TypedExprKind::MapRead { map, keys } => {
                self.lookup_key(*map, keys, tuple.span)?;
                self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
                Ok((Reg::R0, off as i16, ty))
            }
            other => unreachable!("{other:?} isn't a tuple held anywhere"),
        }
    }

    // Evaluates `values` into scratch, each at `base` plus the offset of its
    // field.
    pub(super) fn write_values(
        &mut self,
        base: i16,
        layout: &KeyLayout,
        values: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        for (value, &(ty, off)) in values.iter().zip(&layout.fields) {
            let off = base + off as i16;
            match ty {
                // A formatted value is an integer until userspace shows it as
                // text.
                Type::Int { .. } | Type::Formatted(_) => {
                    self.expr(value)?;
                    self.b.set_span(span);
                    self.store_u64(Reg::R7, off, Reg::R0);
                }
                Type::UserSymbol => {
                    self.expr(value)?;
                    self.store_u64(Reg::R7, off, Reg::R0);
                    self.store_process(off + 8)?;
                }
                Type::Stack { user, frames } => {
                    self.b.set_span(value.span);
                    // A stack kept by a pair was recorded at its start,
                    // possibly in a different process. Copy both the hash and
                    // the process ID, if there is one.
                    match &value.kind {
                        TypedExprKind::Builtin(_) => self.stack(user, frames.depth, off)?,
                        TypedExprKind::Var(var) => {
                            for word in (0..ty.size() as i16).step_by(8) {
                                self.load_u64(Reg::R1, Reg::R7, self.vars[*var] + word);
                                self.store_u64(Reg::R7, off + word, Reg::R1);
                            }
                        }
                        TypedExprKind::OpenStart {
                            pair,
                            keys,
                            part: StartPart::Kept(index),
                        } => {
                            let from = self.pairs[*pair].value.fields[index + 1].1 as i16;
                            let missing = self.b.label();
                            self.find_open_start(*pair, keys, value.span, missing)?;
                            for word in (0..ty.size() as i16).step_by(8) {
                                self.load_u64(Reg::R1, Reg::R0, from + word);
                                self.store_u64(Reg::R7, off + word, Reg::R1);
                            }
                            self.b.bind(missing);
                        }
                        _ => unreachable!("only builtins and pair fields hold stacks"),
                    }
                    self.b.set_span(span);
                }
                Type::Joined => {
                    let TypedExprKind::Join { ptr, user } = &value.kind else {
                        unreachable!("only join() makes joined strings")
                    };
                    self.join(ptr, *user, off)?;
                    self.b.set_span(span);
                }
                Type::Str { len } => {
                    self.string(value, off, len as i32)?;
                    self.b.set_span(span);
                }
                Type::Prefix { max } => {
                    let TypedExprKind::ReadPrefix { ptr, user, len } = &value.kind else {
                        unreachable!("only buf() makes prefixes")
                    };
                    self.prefix(ptr, *user, len, max as i32, off)?;
                    self.b.set_span(span);
                }
                Type::Bytes { len, .. } => {
                    let TypedExprKind::ReadBytes(from) = &value.kind else {
                        unreachable!("only buf() and ntop() make bytes")
                    };
                    self.bytes(from, off, len as u32)?;
                    self.b.set_span(span);
                }
                Type::Tuple(elements) => {
                    self.tuple(value, off, &KeyLayout::new(elements))?;
                    self.b.set_span(span);
                }
            }
        }
        Ok(())
    }

    // The caller has zeroed the length and all the padding. The length given
    // to the helper is the exact one, which the verifier knows is within
    // bounds, rather than the maximum. A short read that ends at a page
    // boundary then never touches the next page.
    fn prefix(
        &mut self,
        ptr: &TypedExpr,
        user: bool,
        len: &TypedExpr,
        max: i32,
        off: i16,
    ) -> Result<(), Diagnostic> {
        let (bounded, done) = (self.b.label(), self.b.label());
        self.expr(ptr)?;
        let slot = self.push_temp(ptr.span)?;
        self.store_u64(Reg::R10, slot, Reg::R0);
        self.expr(len)?;
        self.temps -= 1;
        let empty = if len.ty.is_signed() {
            JmpOp::Sle
        } else {
            JmpOp::Eq
        };
        self.b.jump_if(empty, Reg::R0, Operand::Imm(0), done);
        self.b
            .jump_if(JmpOp::Le, Reg::R0, Operand::Imm(max), bounded);
        self.mov(Reg::R0, Operand::Imm(max));
        self.b.bind(bounded);
        self.store_u64(Reg::R7, off, Reg::R0);
        self.mov(Reg::R2, Operand::Reg(Reg::R0));
        self.load_u64(Reg::R3, Reg::R10, slot);
        self.mov(Reg::R1, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(i32::from(off) + 8));
        self.b.emit(Insn::Call(if user {
            BpfHelperFunction::ProbeReadUser
        } else {
            BpfHelperFunction::ProbeReadKernel
        }));
        self.b.bind(done);
        Ok(())
    }

    // Copies `len` bytes into scratch at `off`. Unlike for strings, the bytes
    // after a NUL are kept.
    pub(super) fn bytes(&mut self, from: &BytesFrom, off: i16, len: u32) -> Result<(), Diagnostic> {
        match from {
            BytesFrom::Context { offset } => self.copy_context(*offset, off, len),
            BytesFrom::Memory { ptr, user } => {
                self.expr(ptr)?;
                self.mov(Reg::R3, Operand::Reg(Reg::R0));
                self.mov(Reg::R1, Operand::Reg(Reg::R7));
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(off.into()));
                self.mov(Reg::R2, Operand::Imm(len as i32));
                // If the read fails, the helper zeroes the bytes.
                self.b.emit(Insn::Call(if *user {
                    BpfHelperFunction::ProbeReadUser
                } else {
                    BpfHelperFunction::ProbeReadKernel
                }));
            }
        }
        Ok(())
    }

    // Copies `len` bytes at `offset` in the context into scratch at `off`. It
    // uses the largest pieces that keep both sides aligned, because the
    // verifier requires context loads to be aligned.
    pub(super) fn copy_context(&mut self, offset: u32, off: i16, len: u32) {
        let mut done = 0;
        while done < len {
            let at = offset + done;
            let size = [8, 4, 2, 1]
                .into_iter()
                .find(|&s| at.is_multiple_of(s) && done.is_multiple_of(s) && done + s <= len)
                .unwrap();
            let size_kind = match size {
                8 => Size::U64,
                4 => Size::U32,
                2 => Size::U16,
                _ => Size::U8,
            };
            self.b.emit(Insn::Load {
                size: size_kind,
                dst: Reg::R0,
                src: Reg::R6,
                off: at as i16,
            });
            self.b.emit(Insn::Store {
                size: size_kind,
                dst: Reg::R7,
                off: off + done as i16,
                src: Reg::R0,
            });
            done += size;
        }
    }

    // Reads strings into scratch at `off` through the array of pointers at
    // `ptr`, each into a slot of `JOIN_ARG_LEN` bytes. It stops at the first
    // null pointer, or the first pointer that can't be read. The caller has
    // zeroed the slots, so the rest stay empty. The loop is unrolled because
    // the verifier needs the offset of every slot to be fixed.
    pub(super) fn join(&mut self, ptr: &TypedExpr, user: bool, off: i16) -> Result<(), Diagnostic> {
        let (read, read_str) = if user {
            (
                BpfHelperFunction::ProbeReadUser,
                BpfHelperFunction::ProbeReadUserStr,
            )
        } else {
            (
                BpfHelperFunction::ProbeReadKernel,
                BpfHelperFunction::ProbeReadKernelStr,
            )
        };
        self.expr(ptr)?;
        self.b.set_span(ptr.span);
        let array = self.push_temp(ptr.span)?;
        let element = self.push_temp(ptr.span)?;
        self.store_u64(Reg::R10, array, Reg::R0);
        let end = self.b.label();
        for index in 0..JOIN_ARGS {
            // element = array[index]
            self.mov(Reg::R1, Operand::Reg(Reg::R10));
            self.alu(AluOp::Add, Reg::R1, Operand::Imm(element.into()));
            self.mov(Reg::R2, Operand::Imm(8));
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R3,
                src: Reg::R10,
                off: array,
            });
            self.alu(AluOp::Add, Reg::R3, Operand::Imm(8 * index as i32));
            self.b.emit(Insn::Call(read));
            self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), end);
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R3,
                src: Reg::R10,
                off: element,
            });
            self.b.jump_if(JmpOp::Eq, Reg::R3, Operand::Imm(0), end);
            self.mov(Reg::R1, Operand::Reg(Reg::R7));
            let slot = off as i32 + (index * JOIN_ARG_LEN) as i32;
            self.alu(AluOp::Add, Reg::R1, Operand::Imm(slot));
            self.mov(Reg::R2, Operand::Imm(JOIN_ARG_LEN as i32));
            self.b.emit(Insn::Call(read_str));
        }
        self.b.bind(end);
        self.temps -= 2;
        Ok(())
    }

    // Writes a stack into a key at `off` in scratch. The key holds a hash of
    // the frames, which are saved in the stacks map under that hash. For a
    // user stack, the process ID follows it. The top bit of the hash is always
    // set. If it isn't, the word is instead the error returned by
    // `bpf_get_stack`, for userspace to report.
    //
    // This uses a hash map, which keeps stacks whose hashes collide in the
    // same bucket. The kernel's own stack trace map instead refuses a stack if
    // its bucket already holds another one.
    //
    // If there are fewer than `MAX_STACK_DEPTH` frames, the rest of the saved
    // value is left over from earlier stacks, so userspace only reads `depth`
    // of them.
    pub(super) fn stack(&mut self, user: bool, depth: u8, off: i16) -> Result<(), Diagnostic> {
        let stacks = self.stacks.expect("a stack map when stacks are used");
        let failed = self.b.label();
        let done = self.b.label();
        // bpf_get_stack(ctx, frames, size, flags) zeroes the part of the
        // buffer that it doesn't fill, so what was there before doesn't affect
        // the hash or the saved frames.
        self.mov(Reg::R1, Operand::Reg(Reg::R6));
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(self.layout.stack.into()));
        let build_ids = user && self.build_ids;
        let frame_size = if build_ids { BUILD_ID_FRAME_SIZE } else { 8 };
        let words = (u32::from(depth) * frame_size / 8) as i16;
        self.mov(Reg::R3, Operand::Imm(8 * i32::from(words)));
        let flags = match (user, build_ids) {
            (false, _) => 0,
            (true, false) => BPF_F_USER_STACK,
            (true, true) => BPF_F_USER_STACK | BPF_F_USER_BUILD_ID,
        };
        self.mov(Reg::R4, Operand::Imm(flags));
        self.b.emit(Insn::Call(BpfHelperFunction::GetStack));
        self.b.jump_if(JmpOp::Slt, Reg::R0, Operand::Imm(0), failed);

        // h = (h ^ word) * M; h ^= h >> 32, over every word.
        self.mov(Reg::R1, Operand::Imm(0));
        self.b.emit(Insn::LoadImm64 {
            dst: Reg::R4,
            imm: STACK_HASH_MULTIPLIER,
        });
        for word in 0..words {
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R2,
                src: Reg::R7,
                off: self.layout.stack + 8 * word,
            });
            self.alu(AluOp::Xor, Reg::R1, Operand::Reg(Reg::R2));
            self.alu(AluOp::Mul, Reg::R1, Operand::Reg(Reg::R4));
            self.mov(Reg::R2, Operand::Reg(Reg::R1));
            self.alu(AluOp::Rsh, Reg::R2, Operand::Imm(32));
            self.alu(AluOp::Xor, Reg::R1, Operand::Reg(Reg::R2));
        }
        self.mov(Reg::R2, Operand::Imm(1));
        self.alu(AluOp::Lsh, Reg::R2, Operand::Imm(63));
        self.alu(AluOp::Or, Reg::R1, Operand::Reg(Reg::R2));
        self.store_u64(Reg::R7, off, Reg::R1);

        // Save the frames, unless there is already a stack with this hash. If
        // the map is full, the key refers to a stack that isn't there, which
        // userspace reports as lost.
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: stacks,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(off.into()));
        self.mov(Reg::R3, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(self.layout.stack.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_NOEXIST));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.b.jump(done);

        self.b.bind(failed);
        self.mov(Reg::R1, Operand::Imm(0));
        self.alu(AluOp::Sub, Reg::R1, Operand::Reg(Reg::R0));
        self.store_u64(Reg::R7, off, Reg::R1);

        self.b.bind(done);
        if user {
            self.store_process(off + 8)?;
        }
        Ok(())
    }

    // Writes the process ID as a u64 at `off`. If the kernel's types allow it,
    // the upper half then gets the identity of the program run by the process.
    fn store_process(&mut self, off: i16) -> Result<(), Diagnostic> {
        self.b
            .emit(Insn::Call(BpfHelperFunction::GetCurrentPidTgid));
        self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
        self.store_u64(Reg::R7, off, Reg::R0);
        if let Some(image) = self.image {
            self.expr(image)?;
            self.b.emit(Insn::Store {
                size: Size::U32,
                dst: Reg::R7,
                off: off + 4,
                src: Reg::R0,
            });
        }
        Ok(())
    }
}
