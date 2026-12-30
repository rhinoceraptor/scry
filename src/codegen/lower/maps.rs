//! Reading, updating and deleting the entries of the script's maps.

use super::*;

impl Lower<'_> {
    // Lowers `@map[keys] = count()`, `sum(value)` and the like. This updates
    // the current CPU's value for the key, or inserts a starting value if the
    // key is new.
    pub(super) fn update(
        &mut self,
        map: &CompiledMap,
        keys: &[TypedExpr],
        value: Option<&TypedExpr>,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let done = self.b.label();
        let aggregate = map.info.value;

        if map.is_raw() {
            let value = value.expect("a map of strings or tuples is assigned a value");
            self.assign_raw(map, keys, value, span)?;
            self.b.set_span(previous);
            return Ok(());
        }

        // The argument goes on the stack, which the helper calls made while
        // building the key don't overwrite.
        if let Some(value) = value {
            self.expr(value)?;
            self.b.set_span(span);
            self.store_u64(Reg::R10, UPDATE, Reg::R0);
        }

        if map.is_shared() {
            self.assign(map, keys, span)?;
            self.b.set_span(previous);
            return Ok(());
        }
        if map.is_array() {
            // The map is a one-entry array, so the entry always exists.
            self.lookup_array(map.map, 0);
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
            self.apply(aggregate, done);
            self.b.bind(done);
            self.b.set_span(previous);
            return Ok(());
        }

        self.zero_scratch(map.kernel_key_size());
        self.write_values(0, &map.key, keys, span)?;
        match aggregate {
            MapValue::Hist { signed } => self.hist_bucket(map.key.size as i16, signed),
            MapValue::Lhist {
                signed,
                min,
                max,
                step,
            } => self.lhist_bucket(map.key.size as i16, signed, min, max, step),
            MapValue::Llhist { signed, log } => {
                self.llhist_bucket(map.key.size as i16, signed, &log.bounds())
            }
            MapValue::Tseries {
                interval,
                intervals,
                ..
            } => self.tseries_bucket(map.key.size as i16, interval, intervals),
            _ => {}
        }

        let insert = self.b.label();
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: map.map,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), insert);
        self.apply(aggregate, done);
        self.b.jump(done);

        // Insert the starting value: 1 for a count, the argument for a sum, or
        // the argument and 1 for the others, where the 1 means that the value
        // is set or counts it.
        //
        // This uses BPF_ANY rather than BPF_NOEXIST. If another CPU has
        // inserted the key since our lookup, the insert only sets our CPU's
        // value, which is still correct.
        self.b.bind(insert);
        let (first, second) = match aggregate {
            MapValue::Count
            | MapValue::Hist { .. }
            | MapValue::Lhist { .. }
            | MapValue::Llhist { .. } => (Some(1), None),
            // `tseries_bucket` has already stored the time after the argument.
            MapValue::Sum { .. } | MapValue::Tseries { .. } => (None, None),
            MapValue::Min { .. }
            | MapValue::Max { .. }
            | MapValue::Avg { .. }
            | MapValue::Stats { .. } => (None, Some(1)),
            MapValue::Value { .. } | MapValue::Str { .. } | MapValue::Tuple(_) => {
                unreachable!("assign() stores values")
            }
        };
        for (off, imm) in [(UPDATE, first), (UPDATE + 8, second)] {
            if let Some(imm) = imm {
                self.b.emit(Insn::StoreImm {
                    size: Size::U64,
                    dst: Reg::R10,
                    off,
                    imm,
                });
            }
        }
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: map.map,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(UPDATE.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_ANY));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.count_update(map, false, done);
        self.b.bind(done);
        self.b.set_span(previous);
        Ok(())
    }

    // Lowers `@map[keys] = value` for an integer, which is already on the
    // stack.
    fn assign(
        &mut self,
        map: &CompiledMap,
        keys: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let done = self.b.label();
        if map.is_array() {
            self.lookup_array(map.map, 0);
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R1,
                src: Reg::R10,
                off: UPDATE,
            });
            self.store_u64(Reg::R0, 0, Reg::R1);
            self.b.bind(done);
            return Ok(());
        }
        self.zero_scratch(map.key.size);
        self.write_values(0, &map.key, keys, span)?;
        self.update_elem(map, Reg::R10, UPDATE);
        Ok(())
    }

    // Lowers `@map[keys] = value` for a string or tuple. The key is built in
    // scratch with the value after it, and then stored with one update.
    fn assign_raw(
        &mut self,
        map: &CompiledMap,
        keys: &[TypedExpr],
        value: &TypedExpr,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let key_size = map.kernel_key_size();
        self.zero_scratch(key_size + value_size(map.info.value));
        self.write_values(0, &map.key, keys, span)?;
        match map.info.value {
            MapValue::Str { len } => self.string(value, key_size as i16, len as i32)?,
            MapValue::Tuple(elements) => {
                self.tuple(value, key_size as i16, &KeyLayout::new(elements))?
            }
            _ => unreachable!("only strings and tuples are built in scratch"),
        }
        self.b.set_span(span);
        self.update_elem(map, Reg::R7, key_size as i16);
        Ok(())
    }

    // Sets the map's entry for the key at the start of scratch to the value at
    // `base` + `off`. If this fails, the map is most likely full, and the
    // failure is counted.
    fn update_elem(&mut self, map: &CompiledMap, base: Reg, off: i16) {
        let done = self.b.label();
        if map.stored.is_some() {
            // Check whether the key is new, so that new keys can be counted.
            let missing = self.b.label();
            self.store_imm_u64(IS_NEW, 1);
            self.b.emit(Insn::LoadMap {
                dst: Reg::R1,
                map: map.map,
            });
            self.mov(Reg::R2, Operand::Reg(Reg::R7));
            self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
            self.store_imm_u64(IS_NEW, 0);
            self.b.bind(missing);
        }
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: map.map,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Reg(base));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(off.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_ANY));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.count_update(map, true, done);
        self.b.bind(done);
    }

    // Counts the result of an update, which is in r0. A failure most likely
    // means that the map is full. In a map that evicts entries, keys that were
    // added are counted too. With `may_exist`, the slot at `IS_NEW` says
    // whether the key is new. Otherwise it always is. This ends by continuing
    // after the code or jumping to `done`.
    fn count_update(&mut self, map: &CompiledMap, may_exist: bool, done: Label) {
        let failed = self.b.label();
        match map.stored {
            Some(stored) => {
                self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), failed);
                if may_exist {
                    self.load_u64(Reg::R1, Reg::R10, IS_NEW);
                    self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), done);
                }
                self.add_to_error(stored, 1, done);
                self.b.jump(done);
                self.b.bind(failed);
            }
            None => self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done),
        }
        self.add_to_error(self.errors_layout.failed_updates(map.map.0), 1, done);
    }

    // Evaluates `@map[keys]` into r0, or 0 if the key isn't in the map.
    pub(super) fn read_map(
        &mut self,
        map: crate::types::MapId,
        keys: &[TypedExpr],
        span: Span,
        exists: bool,
    ) -> Result<(), Diagnostic> {
        let missing = self.b.label();
        let done = self.b.label();
        self.lookup_key(map, keys, span)?;
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
        if exists {
            self.mov(Reg::R0, Operand::Imm(1));
        } else {
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R0,
                src: Reg::R0,
                off: 0,
            });
        }
        self.b.jump(done);
        self.b.bind(missing);
        self.mov(Reg::R0, Operand::Imm(0));
        self.b.bind(done);
        Ok(())
    }

    // Looks up `@map[keys]`, leaving a pointer to its value in r0, or 0 if the
    // key isn't in the map. The key is built in the lookup area for the
    // current level.
    pub(super) fn lookup_key(
        &mut self,
        map: crate::types::MapId,
        keys: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let map = &self.maps[map.0];
        if map.is_array() {
            self.lookup_array(map.map, 0);
            return Ok(());
        }
        self.lookup_in(map.map, &map.key, keys, span)
    }

    // Looks up `keys` in `map`, laid out as in `layout`. Leaves a pointer to
    // the value in r0, or 0 if the key isn't in the map.
    pub(super) fn lookup_in(
        &mut self,
        map: MapId,
        layout: &KeyLayout,
        keys: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let base = self.layout.lookup + self.read_level * self.layout.lookup_size;
        self.zero_range(base, layout.size);
        self.read_level += 1;
        let written = self.write_values(base, layout, keys, span);
        self.read_level -= 1;
        written?;
        self.b.set_span(span);
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(base.into()));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        Ok(())
    }

    // Lowers `delete(@map[keys])`. Deleting a key that isn't in the map does
    // nothing.
    pub(super) fn delete(
        &mut self,
        map: &CompiledMap,
        keys: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        self.zero_scratch(map.kernel_key_size());
        self.write_values(0, &map.key, keys, span)?;
        // An entry of a histogram or series has one kernel key per bucket,
        // with the bucket after the script's key.
        let buckets = match map.info.value {
            MapValue::Hist { .. } => Some(u64::from(hist_bucket(u64::MAX, false)) + 1),
            MapValue::Lhist { min, max, step, .. } => Some(Linear { min, max, step }.buckets() + 2),
            MapValue::Llhist { log, .. } => Some(log.bounds().len() as u64 + 1),
            MapValue::Tseries { intervals, .. } => Some(u64::from(intervals)),
            _ => None,
        };
        for bucket in 0..buckets.unwrap_or(1) {
            if buckets.is_some() {
                self.mov(Reg::R1, Operand::Imm(bucket as i32));
                self.store_u64(Reg::R7, map.key.size as i16, Reg::R1);
            }
            self.b.emit(Insn::LoadMap {
                dst: Reg::R1,
                map: map.map,
            });
            self.mov(Reg::R2, Operand::Reg(Reg::R7));
            self.b.emit(Insn::Call(BpfHelperFunction::MapDeleteElem));
            if let Some(stored) = map.stored {
                // Only count the key as removed if the delete found it.
                let next = self.b.label();
                self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), next);
                self.add_to_error(stored, -1, next);
                self.b.bind(next);
            }
        }
        self.b.set_span(previous);
        Ok(())
    }
}
