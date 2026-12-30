//! Pairs: storing a start, and matching an end with it.

use super::*;

impl Lower<'_> {
    // Records that pair `pair` started for `keys`. The time and each kept
    // value are built in scratch at `pair_base` and stored under the key. If
    // the key already has an open start, the new one replaces it, and this is
    // counted.
    pub(super) fn pair_start(
        &mut self,
        pair: usize,
        keys: &[TypedExpr],
        captures: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let compiled = &self.pairs[pair];
        let (map, key, value) = (compiled.map, compiled.key.clone(), compiled.value.clone());
        let base = self.layout.pair;
        // Strings need zeros in the bytes after their end.
        self.zero_range(base, value.size);
        let kept = KeyLayout {
            fields: value.fields[1..].to_vec(),
            size: value.size,
        };
        self.write_values(base, &kept, captures, span)?;
        self.zero_scratch(key.size);
        self.write_values(0, &key, keys, span)?;
        if self.pairs[pair].info.nested {
            self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
            self.store_u64(Reg::R7, base, Reg::R0);
            self.nested_push(pair);
            self.b.set_span(previous);
            return Ok(());
        }
        let new = self.b.label();
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), new);
        self.count_error(self.errors_layout.pair(pair, PairCounter::Restarted));
        self.b.bind(new);
        self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
        self.store_u64(Reg::R7, base, Reg::R0);
        let done = self.b.label();
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(base.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_ANY));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
        self.count_error(self.errors_layout.pair(pair, PairCounter::Dropped));
        self.b.bind(done);
        self.b.set_span(previous);
        Ok(())
    }

    // Pushes the start built in scratch at `pair_base` onto a nested pair's
    // stack, for the key at the start of scratch. If the key has no stack,
    // this creates one. If the stack or the map is full, the start is dropped
    // and counted.
    fn nested_push(&mut self, pair: usize) {
        let compiled = &self.pairs[pair];
        let (map, record, size) = (compiled.map, compiled.value.size, compiled.map_value_size());
        let base = self.layout.pair;
        let (found, too_deep, done) = (self.b.label(), self.b.label(), self.b.label());
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), found);
        // Insert an empty stack, built after the start in scratch. If another
        // CPU inserts one first, this insert fails and the lookup finds the
        // other CPU's stack.
        let empty = base + record as i16;
        self.zero_range(empty, size);
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(empty.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_NOEXIST));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), found);
        self.count_error(self.errors_layout.pair(pair, PairCounter::Dropped));
        self.b.jump(done);

        self.b.bind(found);
        // r8 points to the stack, which has the depth and then the starts. r9
        // points to the free slot.
        self.mov(Reg::R8, Operand::Reg(Reg::R0));
        self.load_u64(Reg::R1, Reg::R8, 0);
        self.b.jump_if(
            JmpOp::Ge,
            Reg::R1,
            Operand::Imm(MAX_NESTING as i32),
            too_deep,
        );
        self.alu(AluOp::Mul, Reg::R1, Operand::Imm(record as i32));
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(8));
        self.mov(Reg::R9, Operand::Reg(Reg::R8));
        self.alu(AluOp::Add, Reg::R9, Operand::Reg(Reg::R1));
        for word in (0..record).step_by(8) {
            self.load_u64(Reg::R1, Reg::R7, base + word as i16);
            self.store_u64(Reg::R9, word as i16, Reg::R1);
        }
        self.load_u64(Reg::R1, Reg::R8, 0);
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(1));
        self.store_u64(Reg::R8, 0, Reg::R1);
        self.b.jump(done);

        self.b.bind(too_deep);
        self.count_error(self.errors_layout.pair(pair, PairCounter::TooDeep));
        self.b.bind(done);
    }

    // Pops the latest start of nested pair `pair` from the stack that r0
    // points to, leaving a pointer to the stack in r8 and to the start in r9.
    // If the stack is empty, the end is counted as unmatched and the program
    // returns.
    fn nested_pop(&mut self, pair: usize, exit: Label) {
        let record = self.pairs[pair].value.size;
        let (empty, popped) = (self.b.label(), self.b.label());
        self.mov(Reg::R8, Operand::Reg(Reg::R0));
        self.load_u64(Reg::R1, Reg::R8, 0);
        // Subtract first, then do a single unsigned comparison. For an empty
        // stack the subtraction wraps around, and the comparison also shows
        // the verifier that the slot is inside the value. Checking for 0
        // before subtracting doesn't work: older kernels (5.10) don't narrow a
        // range on `== 0`, so they would still consider -1 possible.
        self.alu(AluOp::Sub, Reg::R1, Operand::Imm(1));
        self.b
            .jump_if(JmpOp::Ge, Reg::R1, Operand::Imm(MAX_NESTING as i32), empty);
        self.store_u64(Reg::R8, 0, Reg::R1);
        self.alu(AluOp::Mul, Reg::R1, Operand::Imm(record as i32));
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(8));
        self.mov(Reg::R9, Operand::Reg(Reg::R8));
        self.alu(AluOp::Add, Reg::R9, Operand::Reg(Reg::R1));
        self.b.jump(popped);
        self.b.bind(empty);
        self.count_error(self.errors_layout.pair(pair, PairCounter::Unmatched));
        self.b.jump(exit);
        self.b.bind(popped);
    }

    // Ends pair `pair` for `keys`. This copies the start time and kept values
    // into `vars`, replaces the start time with the time since then, and
    // removes the entry. If there is no open start, it is counted and the
    // program returns.
    //
    // Two ends for the same key on different CPUs can both find the start.
    // Only the one whose delete succeeds uses it, and the other is counted as
    // unmatched, so no start is timed twice.
    pub(super) fn pair_end(
        &mut self,
        pair: usize,
        keys: &[TypedExpr],
        vars: &[usize],
        exit: Label,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let compiled = &self.pairs[pair];
        let (map, key, value) = (compiled.map, compiled.key.clone(), compiled.value.clone());
        self.zero_scratch(key.size);
        self.write_values(0, &key, keys, span)?;
        self.b.set_span(span);
        let found = self.b.label();
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), found);
        self.count_error(self.errors_layout.pair(pair, PairCounter::Unmatched));
        self.b.jump(exit);
        self.b.bind(found);
        let nested = self.pairs[pair].info.nested;
        let start = if nested {
            self.nested_pop(pair, exit);
            Reg::R9
        } else {
            Reg::R0
        };
        for (&var, &(ty, off)) in vars.iter().zip(&value.fields) {
            let size = ty.size();
            for word in (0..size).step_by(8) {
                self.load_u64(Reg::R1, start, (off + word) as i16);
                self.store_u64(Reg::R7, self.vars[var] + word as i16, Reg::R1);
            }
        }
        if nested {
            // Delete the stack once it is empty.
            let keep = self.b.label();
            self.load_u64(Reg::R1, Reg::R8, 0);
            self.b.jump_if(JmpOp::Ne, Reg::R1, Operand::Imm(0), keep);
            self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
            self.mov(Reg::R2, Operand::Reg(Reg::R7));
            self.b.emit(Insn::Call(BpfHelperFunction::MapDeleteElem));
            self.b.bind(keep);
        }
        let ns = self.vars[vars[0]];
        self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: Reg::R1,
            src: Reg::R7,
            off: ns,
        });
        self.alu(AluOp::Sub, Reg::R0, Operand::Reg(Reg::R1));
        self.store_u64(Reg::R7, ns, Reg::R0);
        if nested {
            self.b.set_span(previous);
            return Ok(());
        }
        // The key is still at the start of scratch.
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapDeleteElem));
        // This repeats the code for an unmatched end, so that every jump goes
        // forward.
        let owned = self.b.label();
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), owned);
        self.count_error(self.errors_layout.pair(pair, PairCounter::Unmatched));
        self.b.jump(exit);
        self.b.bind(owned);
        self.b.set_span(previous);
        Ok(())
    }

    // Leaves a pointer in r0 to the latest open start of pair `pair` for
    // `keys`, or jumps to `missing` if there is none.
    pub(super) fn find_open_start(
        &mut self,
        pair: usize,
        keys: &[TypedExpr],
        span: Span,
        missing: Label,
    ) -> Result<(), Diagnostic> {
        let compiled = &self.pairs[pair];
        let (map, key) = (compiled.map, compiled.key.clone());
        let (record, nested) = (compiled.value.size, compiled.info.nested);
        self.lookup_in(map, &key, keys, span)?;
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
        if nested {
            // Get the top of the stack. This is checked in the same way as in
            // `nested_pop`: the depth of an empty stack wraps around, and the
            // comparison shows the verifier that the slot is inside the value.
            self.load_u64(Reg::R1, Reg::R0, 0);
            self.alu(AluOp::Sub, Reg::R1, Operand::Imm(1));
            self.b.jump_if(
                JmpOp::Ge,
                Reg::R1,
                Operand::Imm(MAX_NESTING as i32),
                missing,
            );
            self.alu(AluOp::Mul, Reg::R1, Operand::Imm(record as i32));
            self.alu(AluOp::Add, Reg::R1, Operand::Imm(8));
            self.alu(AluOp::Add, Reg::R0, Operand::Reg(Reg::R1));
        }
        Ok(())
    }
}
