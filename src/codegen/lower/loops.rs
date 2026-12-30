//! Loops: unrolled ones, and ones whose body is a callback of `bpf_loop` or
//! `bpf_for_each_map_elem`.

use super::*;

// Why a `bpf_loop` callback stopped early. The callback writes this to a flag
// in the program's stack.
const STOP_BREAK: i32 = 1;

const STOP_EXIT: i32 = 2;

const STOP_RETURN: i32 = 3;

// What the callback of a loop is called for.
#[derive(Clone, Copy)]
pub(super) enum Each<'a> {
    /// A pass of a counted loop.
    Pass(&'a Counter),
    /// An entry of a map, put in the variables `keys` and `value`.
    Entry {
        map: &'a CompiledMap,
        keys: &'a [usize],
        value: usize,
    },
}

impl Lower<'_> {
    // Lowers a loop that runs as a loop: the body runs once for each value of
    // the counter, up to but not including the end, and at most `max_passes`
    // times.
    //
    // The verifier follows every pass, so it has to see that their number is
    // limited. The counter and the end are in scratch, where it doesn't know
    // their values. So this also counts the passes in a stack slot, where it
    // does.
    pub(super) fn counted_loop(
        &mut self,
        counter: &Counter,
        body: &[TypedStmt],
        exit: Label,
        span: Span,
    ) -> Result<(), Diagnostic> {
        if counter.callback {
            return self.callback_loop(counter, body, exit, span);
        }
        let previous = self.b.set_span(span);
        self.set_var(counter.var, &counter.start, span)?;
        self.set_var(counter.end_var, &counter.end, span)?;
        self.b.set_span(span);
        let passes = self.push_temp(span)?;
        self.mov(Reg::R0, Operand::Imm(0));
        self.store_u64(Reg::R10, passes, Reg::R0);
        let (top, cut, end) = (self.b.label(), self.b.label(), self.b.label());
        let (var, end_var) = (self.vars[counter.var], self.vars[counter.end_var]);
        self.b.bind(top);
        self.load_u64(Reg::R1, Reg::R7, var);
        self.load_u64(Reg::R2, Reg::R7, end_var);
        let at_end = if counter.signed {
            JmpOp::Sge
        } else {
            JmpOp::Ge
        };
        self.b.jump_if(at_end, Reg::R1, Operand::Reg(Reg::R2), end);
        self.load_u64(Reg::R0, Reg::R10, passes);
        self.b.jump_if(
            JmpOp::Ge,
            Reg::R0,
            Operand::Imm(counter.max_passes as i32),
            cut,
        );
        let next = self.b.label();
        self.breaks.push((end, false));
        self.continues.push((next, false));
        let ended = self.stmts(body, exit);
        self.breaks.pop();
        let (_, continued) = self.continues.pop().expect("pushed above");
        self.b.set_span(span);
        // If the body always leaves without `continue`, the end of the loop
        // can't be reached, and the kernel refuses unreachable code.
        if !ended? || continued {
            self.b.bind(next);
            self.load_u64(Reg::R0, Reg::R10, passes);
            self.alu(AluOp::Add, Reg::R0, Operand::Imm(1));
            self.store_u64(Reg::R10, passes, Reg::R0);
            self.load_u64(Reg::R0, Reg::R7, var);
            self.alu(AluOp::Add, Reg::R0, Operand::Imm(1));
            self.store_u64(Reg::R7, var, Reg::R0);
            self.b.jump(top);
        }
        self.b.bind(cut);
        self.count_error(self.errors_layout.cut_loops());
        self.b.bind(end);
        self.temps -= 1;
        self.b.set_span(previous);
        Ok(())
    }

    // Lowers a loop that runs through `bpf_loop`. The body becomes a callback,
    // which the verifier checks only once, however many passes there are.
    //
    // The program passes two stack slots to the callback. The first holds the
    // context. The callback sets the second to say why it stopped early:
    // `STOP_BREAK`, `STOP_EXIT` or `STOP_RETURN`. The counter and the end are
    // scratch variables, which the callback reaches through r7 like the
    // program does.
    fn callback_loop(
        &mut self,
        counter: &Counter,
        body: &[TypedStmt],
        exit: Label,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        self.set_var(counter.var, &counter.start, span)?;
        self.set_var(counter.end_var, &counter.end, span)?;
        self.b.set_span(span);
        let (var, end_var) = (self.vars[counter.var], self.vars[counter.end_var]);
        let wanted = self.push_temp(span)?;
        let stop = self.push_temp(span)?;
        let context = self.push_temp(span)?;
        let done = self.b.label();

        // Calculate the number of passes: 0 if the counter starts at or after
        // the end, or else the difference, limited to the most allowed.
        self.load_u64(Reg::R1, Reg::R7, var);
        self.load_u64(Reg::R2, Reg::R7, end_var);
        let at_end = if counter.signed {
            JmpOp::Sge
        } else {
            JmpOp::Ge
        };
        self.b.jump_if(at_end, Reg::R1, Operand::Reg(Reg::R2), done);
        self.alu(AluOp::Sub, Reg::R2, Operand::Reg(Reg::R1));
        self.store_u64(Reg::R10, wanted, Reg::R2);
        let fits = self.b.label();
        self.b.jump_if(
            JmpOp::Le,
            Reg::R2,
            Operand::Imm(counter.max_passes as i32),
            fits,
        );
        self.mov(Reg::R2, Operand::Imm(counter.max_passes as i32));
        self.b.bind(fits);
        self.mov(Reg::R1, Operand::Reg(Reg::R2));

        let func = self.lower_callback(Each::Pass(counter), body, span)?;
        self.b.emit(Insn::LoadFunc { dst: Reg::R2, func });
        self.store_u64(Reg::R10, context, Reg::R6);
        self.b.emit(Insn::StoreImm {
            size: Size::U64,
            dst: Reg::R10,
            off: stop,
            imm: 0,
        });
        self.mov(Reg::R3, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(context.into()));
        self.mov(Reg::R4, Operand::Imm(0));
        self.b.emit(Insn::Call(BpfHelperFunction::Loop));

        self.leave_loop(stop, body, exit);
        // A loop that stopped early on its own didn't reach its limit on
        // passes.
        self.b.jump_if(JmpOp::Ne, Reg::R1, Operand::Imm(0), done);
        self.load_u64(Reg::R1, Reg::R10, wanted);
        self.b.jump_if(
            JmpOp::Le,
            Reg::R1,
            Operand::Imm(counter.max_passes as i32),
            done,
        );
        self.count_error(self.errors_layout.cut_loops());
        self.b.bind(done);
        self.temps -= 3;
        self.b.set_span(previous);
        Ok(())
    }

    // Lowers a loop through the entries of a map. `bpf_for_each_map_elem`
    // calls the body for each entry, with the same two stack slots as in
    // `callback_loop`.
    pub(super) fn map_loop(
        &mut self,
        entry: Each,
        map: usize,
        body: &[TypedStmt],
        exit: Label,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let stop = self.push_temp(span)?;
        let context = self.push_temp(span)?;
        let func = self.lower_callback(entry, body, span)?;
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: self.maps[map].map,
        });
        self.b.emit(Insn::LoadFunc { dst: Reg::R2, func });
        self.store_u64(Reg::R10, context, Reg::R6);
        self.store_imm_u64(stop, 0);
        self.mov(Reg::R3, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(context.into()));
        self.mov(Reg::R4, Operand::Imm(0));
        self.b.emit(Insn::Call(BpfHelperFunction::ForEachMapElem));
        self.leave_loop(stop, body, exit);
        self.temps -= 2;
        self.b.set_span(previous);
        Ok(())
    }

    // Finishes a loop whose helper ran `body` as a callback. If the callback
    // left through `exit()` or `return`, according to the flag at `stop`, this
    // jumps to where that goes. The flag is left in r1.
    pub(super) fn leave_loop(&mut self, stop: i16, body: &[TypedStmt], exit: Label) {
        let has = |kind: fn(&TypedStmt) -> bool| all_stmts(body).into_iter().any(kind);
        self.load_u64(Reg::R1, Reg::R10, stop);
        if has(|s| matches!(s, TypedStmt::Exit { .. })) {
            self.b
                .jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(STOP_EXIT), exit);
        }
        if has(|s| matches!(s, TypedStmt::Return { .. })) {
            let (end, used) = self.returns.last_mut().expect("blocks set where to return");
            *used = true;
            let end = *end;
            self.b
                .jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(STOP_RETURN), end);
        }
    }

    // Lowers the callback for `callback_loop` or `map_loop` and returns its
    // index in `callbacks`. The callback's last argument points at two stack
    // slots of the program: the context, then the flag that says why it
    // stopped.
    fn lower_callback(
        &mut self,
        each: Each,
        body: &[TypedStmt],
        span: Span,
    ) -> Result<usize, Diagnostic> {
        let program = std::mem::replace(&mut self.b, Builder::new(span));
        let temps = std::mem::replace(&mut self.temps, 0);
        let most_temps = std::mem::replace(&mut self.most_temps, 0);
        let breaks = std::mem::take(&mut self.breaks);
        let continues = std::mem::take(&mut self.continues);
        let returns = std::mem::take(&mut self.returns);
        let lowered = self.callback_body(each, body, span);
        self.breaks = breaks;
        self.continues = continues;
        self.returns = returns;
        self.temps = temps;
        self.callback_temps = self.callback_temps.max(self.most_temps);
        self.most_temps = most_temps;
        let callback = std::mem::replace(&mut self.b, program);
        lowered?;
        let lowered = callback.finish()?;
        self.callbacks.push(Callback {
            kind: match each {
                Each::Pass(_) => CallbackKind::Loop,
                Each::Entry { .. } => CallbackKind::MapElement,
            },
            insns: lowered.insns,
            spans: lowered.spans,
        });
        Ok(self.callbacks.len() - 1)
    }

    // Starts a `map_loop` callback by copying the entry's key and value, which
    // r8 and r9 point to, into the variables of the loop. The body can then
    // safely delete the entry.
    fn read_entry(&mut self, map: &CompiledMap, keys: &[usize], value: usize) {
        for (&var, &(ty, off)) in keys.iter().zip(&map.key.fields) {
            self.copy_words(Reg::R8, off as i16, self.vars[var], ty.size());
        }
        let var = self.vars[value];
        self.copy_words(Reg::R9, 0, var, value_size(map.info.value));
    }

    fn callback_body(
        &mut self,
        each: Each,
        body: &[TypedStmt],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let slots = self.push_temp(span)?;
        let context = match each {
            Each::Pass(_) => Reg::R2,
            Each::Entry { .. } => {
                self.mov(Reg::R8, Operand::Reg(Reg::R2));
                self.mov(Reg::R9, Operand::Reg(Reg::R3));
                Reg::R4
            }
        };
        self.store_u64(Reg::R10, slots, context);
        self.load_u64(Reg::R6, context, 0);
        let failed = self.b.label();
        self.lookup_array(self.scratch, 0);
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), failed);
        self.mov(Reg::R7, Operand::Reg(Reg::R0));

        if let Each::Entry { map, keys, value } = each {
            self.read_entry(map, keys, value);
        }
        let (broke, exited, next) = (self.b.label(), self.b.label(), self.b.label());
        let returned = self.b.label();
        self.breaks.push((broke, false));
        self.continues.push((next, false));
        self.returns.push((returned, false));
        let ended = self.stmts(body, exited)?;
        let (_, used_break) = self.breaks.pop().expect("pushed above");
        let (_, continued) = self.continues.pop().expect("pushed above");
        let (_, used_return) = self.returns.pop().expect("pushed above");
        let has_exit = all_stmts(body)
            .iter()
            .any(|s| matches!(s, TypedStmt::Exit { .. }));
        self.b.set_span(span);
        // If the body always leaves without `continue`, the end of the loop
        // can't be reached, and the kernel refuses unreachable code.
        if !ended || continued {
            self.b.bind(next);
            if let Each::Pass(counter) = each {
                let var = self.vars[counter.var];
                self.load_u64(Reg::R0, Reg::R7, var);
                self.alu(AluOp::Add, Reg::R0, Operand::Imm(1));
                self.store_u64(Reg::R7, var, Reg::R0);
            }
            self.mov(Reg::R0, Operand::Imm(0));
            self.b.emit(Insn::Exit);
        }
        for (used, label, why) in [
            (used_break, broke, STOP_BREAK),
            (has_exit, exited, STOP_EXIT),
            (used_return, returned, STOP_RETURN),
        ] {
            if used {
                self.b.bind(label);
                self.load_u64(Reg::R1, Reg::R10, slots);
                self.b.emit(Insn::StoreImm {
                    size: Size::U64,
                    dst: Reg::R1,
                    off: 8,
                    imm: why,
                });
                self.mov(Reg::R0, Operand::Imm(1));
                self.b.emit(Insn::Exit);
            }
        }
        self.b.bind(failed);
        self.mov(Reg::R0, Operand::Imm(1));
        self.b.emit(Insn::Exit);
        Ok(())
    }
}
