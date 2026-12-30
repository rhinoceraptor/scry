//! Aggregates: updating the value of a map, and finding the bucket of a
//! histogram or series.

use super::*;

impl Lower<'_> {
    // Writes the histogram bucket of the argument on the stack into scratch at
    // `off`, as defined by the `hist_bucket` function. floor(log2(v)) takes
    // six halving steps, without a loop.
    pub(super) fn hist_bucket(&mut self, off: i16, signed: bool) {
        let (value, bucket, shifted) = (Reg::R1, Reg::R0, Reg::R2);
        let store = self.b.label();
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: value,
            src: Reg::R10,
            off: UPDATE,
        });
        self.mov(bucket, Operand::Imm(0));
        if signed {
            self.b.jump_if(JmpOp::Slt, value, Operand::Imm(0), store);
        }
        self.mov(bucket, Operand::Imm(1));
        self.b.jump_if(JmpOp::Eq, value, Operand::Imm(0), store);
        self.mov(bucket, Operand::Imm(2));
        for shift in [32, 16, 8, 4, 2, 1] {
            let smaller = self.b.label();
            self.mov(shifted, Operand::Reg(value));
            self.alu(AluOp::Rsh, shifted, Operand::Imm(shift));
            self.b.jump_if(JmpOp::Eq, shifted, Operand::Imm(0), smaller);
            self.mov(value, Operand::Reg(shifted));
            self.alu(AluOp::Add, bucket, Operand::Imm(shift));
            self.b.bind(smaller);
        }
        self.b.bind(store);
        self.store_u64(Reg::R7, off, bucket);
    }

    // Writes the `lhist()` bucket of the argument on the stack into scratch at
    // `off`. The bucket is 0 below `min`, 1 + (v - min) / step up to `max`,
    // and the one after that for `max` and above. If `min` is negative, even
    // an unsigned value is compared as signed.
    pub(super) fn lhist_bucket(&mut self, off: i16, signed: bool, min: i64, max: i64, step: i64) {
        let (value, bucket, limit) = (Reg::R1, Reg::R0, Reg::R2);
        let (below, at_least) = if signed || min < 0 {
            (JmpOp::Slt, JmpOp::Sge)
        } else {
            (JmpOp::Lt, JmpOp::Ge)
        };
        let store = self.b.label();
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: value,
            src: Reg::R10,
            off: UPDATE,
        });
        self.mov(bucket, Operand::Imm(0));
        self.load_const(limit, min as u64);
        self.b.jump_if(below, value, Operand::Reg(limit), store);
        let buckets = Linear { min, max, step }.buckets();
        self.load_const(bucket, buckets + 1);
        self.load_const(limit, max as u64);
        self.b.jump_if(at_least, value, Operand::Reg(limit), store);
        self.load_const(limit, min as u64);
        self.alu(AluOp::Sub, value, Operand::Reg(limit));
        self.load_const(limit, step as u64);
        self.alu(AluOp::Div, value, Operand::Reg(limit));
        self.mov(bucket, Operand::Reg(value));
        self.alu(AluOp::Add, bucket, Operand::Imm(1));
        self.b.bind(store);
        self.store_u64(Reg::R7, off, bucket);
    }

    // Writes the `llhist()` bucket of the argument on the stack into scratch
    // at `off`. The bucket is the number of `bounds` that are less than or
    // equal to the value.
    //
    // This is a binary search, unrolled into a tree of comparisons that only
    // jumps forward, so each value takes about log2(buckets) comparisons. The
    // bounds fit in an i64, so signed comparisons put negative values in
    // bucket 0.
    pub(super) fn llhist_bucket(&mut self, off: i16, signed: bool, bounds: &[u64]) {
        let (value, bucket) = (Reg::R1, Reg::R0);
        let at_least = if signed { JmpOp::Sge } else { JmpOp::Ge };
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: value,
            src: Reg::R10,
            off: UPDATE,
        });
        let store = self.b.label();
        self.bucket_tree(bounds, 0, bounds.len(), at_least, store);
        self.b.bind(store);
        self.store_u64(Reg::R7, off, bucket);
    }

    // Writes the `tseries()` bucket of the current time into scratch at `off`,
    // and the time itself at `UPDATE + 8`, which becomes the second word of a
    // new entry.
    pub(super) fn tseries_bucket(&mut self, off: i16, interval: u64, intervals: u32) {
        self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
        self.store_u64(Reg::R10, UPDATE + 8, Reg::R0);
        self.load_const(Reg::R1, interval);
        self.alu(AluOp::Div, Reg::R0, Operand::Reg(Reg::R1));
        self.load_const(Reg::R1, u64::from(intervals));
        self.alu(AluOp::Mod, Reg::R0, Operand::Reg(Reg::R1));
        self.store_u64(Reg::R7, off, Reg::R0);
    }

    // Updates the `tseries()` bucket that r0 points to with the argument and
    // the time from the stack. Clobbers r1 to r4.
    fn apply_tseries(&mut self, signed: bool, interval: u64, keeps: SeriesValue) {
        let (current, new) = (Reg::R1, Reg::R2);
        let replace = self.b.label();
        self.load_u64(new, Reg::R10, UPDATE);
        self.load_u64(Reg::R4, Reg::R10, UPDATE + 8);
        // Start the bucket again if it is left over from an earlier interval,
        // or if this CPU has never updated it, in which case its time is 0.
        if keeps != SeriesValue::Last {
            self.load_u64(current, Reg::R0, 8);
            self.b.jump_if(JmpOp::Eq, current, Operand::Imm(0), replace);
            self.load_const(Reg::R3, interval);
            self.alu(AluOp::Div, current, Operand::Reg(Reg::R3));
            self.alu(AluOp::Div, Reg::R4, Operand::Reg(Reg::R3));
            self.b
                .jump_if(JmpOp::Ne, current, Operand::Reg(Reg::R4), replace);
            self.load_u64(current, Reg::R0, 0);
        }
        let better = match (keeps, signed) {
            (SeriesValue::Last, _) => None,
            (SeriesValue::Sum, _) => {
                self.alu(AluOp::Add, new, Operand::Reg(current));
                None
            }
            (SeriesValue::Min, false) => Some(JmpOp::Lt),
            (SeriesValue::Min, true) => Some(JmpOp::Slt),
            (SeriesValue::Max, false) => Some(JmpOp::Gt),
            (SeriesValue::Max, true) => Some(JmpOp::Sgt),
        };
        if let Some(better) = better {
            self.b.jump_if(better, new, Operand::Reg(current), replace);
            self.mov(new, Operand::Reg(current));
        }
        self.b.bind(replace);
        self.store_u64(Reg::R0, 0, new);
        self.load_u64(Reg::R1, Reg::R10, UPDATE + 8);
        self.store_u64(Reg::R0, 8, Reg::R1);
    }

    // Sets r0 to the bucket of the value in r1, which is known to be between
    // `low` and `high`. Every leaf of the tree then jumps to `store`, except
    // for the last one, which is followed by it. Clobbers r2.
    fn bucket_tree(
        &mut self,
        bounds: &[u64],
        low: usize,
        high: usize,
        at_least: JmpOp,
        store: Label,
    ) {
        if low == high {
            self.mov(Reg::R0, Operand::Imm(low as i32));
            if high != bounds.len() {
                self.b.jump(store);
            }
            return;
        }
        // The bucket is `middle` or higher if the value is at least the bound
        // where bucket `middle` starts.
        let middle = (low + high).div_ceil(2);
        let above = self.b.label();
        self.load_const(Reg::R2, bounds[middle - 1]);
        self.b
            .jump_if(at_least, Reg::R1, Operand::Reg(Reg::R2), above);
        self.bucket_tree(bounds, low, middle - 1, at_least, store);
        self.b.bind(above);
        self.bucket_tree(bounds, middle, high, at_least, store);
    }

    // Updates the value that r0 points to with the argument from the stack.
    // Clobbers r1 to r4.
    pub(super) fn apply(&mut self, aggregate: MapValue, done: Label) {
        let load = |b: &mut Builder, dst, src, off| {
            b.emit(Insn::Load {
                size: Size::U64,
                dst,
                src,
                off,
            })
        };
        match aggregate {
            MapValue::Count
            | MapValue::Hist { .. }
            | MapValue::Lhist { .. }
            | MapValue::Llhist { .. } => self.increment_r0(),
            MapValue::Value { .. } | MapValue::Str { .. } | MapValue::Tuple(_) => {
                unreachable!("assign() stores values")
            }
            MapValue::Sum { .. } => {
                load(&mut self.b, Reg::R1, Reg::R0, 0);
                load(&mut self.b, Reg::R2, Reg::R10, UPDATE);
                self.alu(AluOp::Add, Reg::R1, Operand::Reg(Reg::R2));
                self.store_u64(Reg::R0, 0, Reg::R1);
            }
            MapValue::Tseries {
                signed,
                interval,
                keeps,
                ..
            } => self.apply_tseries(signed, interval, keeps),
            MapValue::Avg { .. } | MapValue::Stats { .. } => {
                load(&mut self.b, Reg::R1, Reg::R0, 0);
                load(&mut self.b, Reg::R2, Reg::R10, UPDATE);
                self.alu(AluOp::Add, Reg::R1, Operand::Reg(Reg::R2));
                self.store_u64(Reg::R0, 0, Reg::R1);
                load(&mut self.b, Reg::R1, Reg::R0, 8);
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(1));
                self.store_u64(Reg::R0, 8, Reg::R1);
            }
            MapValue::Min { signed } | MapValue::Max { signed } => {
                // Keep the current value if it is set and the new one doesn't
                // replace it as the smallest or largest.
                let keep = match (aggregate, signed) {
                    (MapValue::Min { .. }, false) => JmpOp::Ge,
                    (MapValue::Min { .. }, true) => JmpOp::Sge,
                    (_, false) => JmpOp::Le,
                    (_, true) => JmpOp::Sle,
                };
                let set = self.b.label();
                load(&mut self.b, Reg::R2, Reg::R10, UPDATE);
                load(&mut self.b, Reg::R1, Reg::R0, 8);
                self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), set);
                load(&mut self.b, Reg::R1, Reg::R0, 0);
                self.b.jump_if(keep, Reg::R2, Operand::Reg(Reg::R1), done);
                self.b.bind(set);
                self.store_u64(Reg::R0, 0, Reg::R2);
                self.b.emit(Insn::StoreImm {
                    size: Size::U64,
                    dst: Reg::R0,
                    off: 8,
                    imm: 1,
                });
            }
        }
    }
}
