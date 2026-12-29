//! `strlen()`, `str_concat()`, `strstr()`, `strcontains()` and `path()`.
//!
//! These work on strings copied into scratch, a word at a time and with no
//! loops: every offset is fixed when the program is generated. They rely on
//! every string being zero from its first NUL to the end of its space.

use super::*;

const LOW_BITS: u64 = 0x7f7f_7f7f_7f7f_7f7f;
const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
const ONES: u64 = 0x0101_0101_0101_0101;

// Where a search keeps things in its area, when it only learns the string to
// find as the probe runs: the string to look in, with as many zero bytes
// after it as the other one is long, then the other, then a mask for each
// of its words.
const NEEDLE: i16 = 2 * MAX_STR_LEN as i16;
const MASKS: i16 = 3 * MAX_STR_LEN as i16;

/// The area a search like that takes.
pub(super) const SEARCH_AREA: u32 = 4 * MAX_STR_LEN as u32;

/// Whether a search only learns the string to find as the probe runs.
pub(super) fn finds_variable(expr: &TypedExpr) -> bool {
    matches!(&expr.kind, TypedExprKind::StrSearch { needle, .. }
        if !matches!(needle.kind, TypedExprKind::Str(_)))
}

fn str_len(expr: &TypedExpr) -> u32 {
    let Type::Str { len } = expr.ty else {
        unreachable!("{:?} isn't a string", expr.ty)
    };
    len as u32
}

impl Lower<'_> {
    // Where `expr`'s string is in scratch: a variable's own place, or
    // `area`, which it is copied to.
    fn string_in_scratch(&mut self, expr: &TypedExpr, area: i16) -> Result<i16, Diagnostic> {
        if let TypedExprKind::Var(var) = expr.kind {
            return Ok(self.vars[var]);
        }
        self.zero_range(area, expr.ty.size());
        self.string(expr, area, str_len(expr) as i32)?;
        Ok(area)
    }

    // `strlen(string)`, into r0.
    pub(super) fn string_length(
        &mut self,
        string: &TypedExpr,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let area = self.enter_string_area();
        let at = self.string_in_scratch(string, area)?;
        self.compare_level -= 1;
        self.b.set_span(span);
        self.count_bytes(at, string.ty.size());
        Ok(())
    }

    // Counts the bytes before the first NUL of the string at `off`, which
    // has `size` bytes of space, into r0. Branches would leave the verifier
    // a known length on each path, and it would follow the rest of the
    // program once for every one.
    fn count_bytes(&mut self, off: i16, size: u32) {
        let (word, set) = (Reg::R1, Reg::R2);
        let (low_bits, high_bits, ones) = (Reg::R3, Reg::R4, Reg::R5);
        self.load_const(low_bits, LOW_BITS);
        self.load_const(high_bits, HIGH_BITS);
        self.load_const(ones, ONES);
        self.mov(Reg::R0, Operand::Imm(0));
        for at in (0..size as i16).step_by(8) {
            self.load_u64(word, Reg::R7, off + at);
            self.mark_set_bytes(set, word, low_bits, high_bits);
            // A 1 for each byte that isn't 0. Multiplying adds them all up
            // in the top byte.
            self.alu(AluOp::Rsh, set, Operand::Imm(7));
            self.alu(AluOp::Mul, set, Operand::Reg(ones));
            self.alu(AluOp::Rsh, set, Operand::Imm(56));
            self.alu(AluOp::Add, Reg::R0, Operand::Reg(set));
        }
    }

    // Sets `set` to the top bit of each byte of `word` that isn't 0. Adding
    // 0x7f to a byte's low 7 bits carries into its top bit unless they are
    // all 0, and never into the next byte.
    fn mark_set_bytes(&mut self, set: Reg, word: Reg, low_bits: Reg, high_bits: Reg) {
        self.mov(set, Operand::Reg(word));
        self.alu(AluOp::And, set, Operand::Reg(low_bits));
        self.alu(AluOp::Add, set, Operand::Reg(low_bits));
        self.alu(AluOp::Or, set, Operand::Reg(word));
        self.alu(AluOp::And, set, Operand::Reg(high_bits));
    }

    // Writes `str_concat(lhs, rhs)` at `off` in scratch, in space the caller
    // zeroed that is at least as long as both strings' types together.
    pub(super) fn concat(
        &mut self,
        lhs: &TypedExpr,
        rhs: &TypedExpr,
        off: i16,
        span: Span,
    ) -> Result<(), Diagnostic> {
        self.string(lhs, off, str_len(lhs) as i32)?;
        let area = self.enter_string_area();
        let from = self.string_in_scratch(rhs, area)?;
        self.compare_level -= 1;
        self.b.set_span(span);
        self.count_bytes(off, lhs.ty.size());
        // It is never longer than its type, but the verifier can't tell.
        let done = self.b.label();
        self.b
            .jump_if(JmpOp::Gt, Reg::R0, Operand::Imm(str_len(lhs) as i32), done);
        self.mov(Reg::R1, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(off.into()));
        self.alu(AluOp::Add, Reg::R1, Operand::Reg(Reg::R0));
        self.mov(Reg::R2, Operand::Imm(str_len(rhs) as i32));
        self.mov(Reg::R3, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(from.into()));
        self.b.emit(Insn::Call(BpfHelperFunction::ProbeReadKernel));
        self.b.bind(done);
        Ok(())
    }

    // Writes the path of the `struct path` `inside` bytes into what the
    // argument at `slot` in the context points to, or if `through`, what the
    // pointer that far into it does, at `off` in scratch. The pointers are
    // loaded directly, not through a helper, so that the verifier knows
    // their types.
    pub(super) fn path(
        &mut self,
        slot: u32,
        through: Option<u32>,
        inside: u32,
        value: &TypedExpr,
        off: i16,
    ) {
        let len = str_len(value);
        let (failed, done) = (self.b.label(), self.b.label());
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: Reg::R1,
            src: Reg::R6,
            off: slot as i16,
        });
        // An iterator's arguments can be null as far as the verifier knows,
        // and so can what they point to, such as a mapping's file.
        if self.iterator {
            self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), failed);
        }
        if let Some(through) = through {
            self.load_u64(Reg::R1, Reg::R1, through as i16);
            self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), failed);
        }
        if inside != 0 {
            self.alu(AluOp::Add, Reg::R1, Operand::Imm(inside as i32));
        }
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(off.into()));
        self.mov(Reg::R3, Operand::Imm(len as i32));
        self.b.emit(Insn::Call(BpfHelperFunction::DPath));
        // The kernel builds the path at the end of the space and then moves
        // it to the start, so there is some of it left past the NUL, and
        // anywhere if it didn't fit.
        self.b.jump_if(JmpOp::Sle, Reg::R0, Operand::Imm(0), failed);
        self.truncate_at_nul(off, len);
        self.b.jump(done);
        self.b.bind(failed);
        self.zero_range(off, value.ty.size());
        self.b.bind(done);
    }

    // Looks for `needle` in `haystack`, into r0: where it first is or -1 if
    // `index`, else 1 or 0. Compares a word, or as much of one as `needle`
    // fills, at each place it could start, and the rest only if that
    // matched.
    pub(super) fn search(
        &mut self,
        haystack: &TypedExpr,
        needle: &TypedExpr,
        index: bool,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let len = str_len(haystack);
        let literal = match &needle.kind {
            TypedExprKind::Str(bytes) => Some(bytes.as_slice()),
            _ => None,
        };
        match literal {
            Some([]) => {
                self.mov(Reg::R0, Operand::Imm(i32::from(!index)));
                return Ok(());
            }
            Some(bytes) if bytes.len() as u32 > len => {
                self.mov(Reg::R0, Operand::Imm(-i32::from(index)));
                return Ok(());
            }
            _ => {}
        }
        let area = self.enter_string_area();
        // The first word to find goes in r1, and in r2 a mask of the bytes
        // of it that count.
        let (at, places, rest) = match literal {
            Some(bytes) => {
                let at = self.string_in_scratch(haystack, area)?;
                self.b.set_span(span);
                let mut words = literal_words(bytes, bytes.len() as u32)
                    .into_iter()
                    .zip(literal_words(&vec![0xff; bytes.len()], bytes.len() as u32));
                let (word, mask) = words.next().expect("at least a byte");
                self.load_const(Reg::R1, word);
                self.load_const(Reg::R2, mask);
                let places = len - bytes.len() as u32 + 1;
                (at, places, Rest::Known(words.collect()))
            }
            None => {
                self.zero_range(area, haystack.ty.size() + needle.ty.size());
                self.string(haystack, area, len as i32)?;
                let from = self.string_in_scratch(needle, area + NEEDLE)?;
                self.b.set_span(span);
                let words = needle.ty.size() as i16 / 8;
                self.mask_words(from, area + MASKS, words);
                self.load_u64(Reg::R1, Reg::R7, from);
                self.load_u64(Reg::R2, Reg::R7, area + MASKS);
                let rest = (1..words)
                    .map(|w| (from + 8 * w, area + MASKS + 8 * w))
                    .collect();
                (area, len, Rest::InScratch(rest))
            }
        };
        self.compare_level -= 1;

        let (found, missing, done) = (self.b.label(), self.b.label(), self.b.label());
        for place in 0..places as i16 {
            // Past its end, the string's words are 0.
            if place > 0 && place % 8 == 0 {
                self.load_u64(Reg::R3, Reg::R7, at + place);
                self.b.jump_if(JmpOp::Eq, Reg::R3, Operand::Imm(0), missing);
            }
            let next = self.b.label();
            if index {
                self.mov(Reg::R0, Operand::Imm(place.into()));
            }
            self.load_u64(Reg::R3, Reg::R7, at + place);
            self.alu(AluOp::And, Reg::R3, Operand::Reg(Reg::R2));
            self.b
                .jump_if(JmpOp::Ne, Reg::R3, Operand::Reg(Reg::R1), next);
            self.compare_rest(&rest, at + place, found, next);
            self.b.jump(found);
            self.b.bind(next);
        }
        self.b.bind(missing);
        self.mov(Reg::R0, Operand::Imm(-i32::from(index)));
        self.b.jump(done);
        self.b.bind(found);
        if !index {
            self.mov(Reg::R0, Operand::Imm(1));
        }
        self.b.bind(done);
        if index {
            // Kept in scratch for a moment, so the verifier forgets which
            // place it was, and doesn't follow the rest of the program once
            // for each.
            self.store_u64(Reg::R7, area, Reg::R0);
            self.load_u64(Reg::R0, Reg::R7, area);
        }
        Ok(())
    }

    // Compares the words after the first, with the string to look in at
    // `at`.
    fn compare_rest(&mut self, rest: &Rest, at: i16, found: Label, next: Label) {
        match rest {
            Rest::Known(words) => {
                for (i, &(word, mask)) in words.iter().enumerate() {
                    self.load_u64(Reg::R4, Reg::R7, at + 8 * (i as i16 + 1));
                    if mask != u64::MAX {
                        self.load_const(Reg::R5, mask);
                        self.alu(AluOp::And, Reg::R4, Operand::Reg(Reg::R5));
                    }
                    self.load_const(Reg::R5, word);
                    self.b
                        .jump_if(JmpOp::Ne, Reg::R4, Operand::Reg(Reg::R5), next);
                }
            }
            Rest::InScratch(words) => {
                for (i, &(word, mask)) in words.iter().enumerate() {
                    self.load_u64(Reg::R5, Reg::R7, mask);
                    self.b.jump_if(JmpOp::Eq, Reg::R5, Operand::Imm(0), found);
                    self.load_u64(Reg::R4, Reg::R7, at + 8 * (i as i16 + 1));
                    self.alu(AluOp::And, Reg::R4, Operand::Reg(Reg::R5));
                    self.load_u64(Reg::R5, Reg::R7, word);
                    self.b
                        .jump_if(JmpOp::Ne, Reg::R4, Operand::Reg(Reg::R5), next);
                }
            }
        }
    }

    // For each of the `words` words at `from`, writes one at `to` with 0xff
    // for each byte that isn't 0.
    fn mask_words(&mut self, from: i16, to: i16, words: i16) {
        self.load_const(Reg::R3, LOW_BITS);
        self.load_const(Reg::R4, HIGH_BITS);
        for word in 0..words {
            self.load_u64(Reg::R1, Reg::R7, from + 8 * word);
            self.mark_set_bytes(Reg::R2, Reg::R1, Reg::R3, Reg::R4);
            // 0x80 - 0x01, with the 0x80 put back.
            self.mov(Reg::R1, Operand::Reg(Reg::R2));
            self.mov(Reg::R5, Operand::Reg(Reg::R2));
            self.alu(AluOp::Rsh, Reg::R5, Operand::Imm(7));
            self.alu(AluOp::Sub, Reg::R1, Operand::Reg(Reg::R5));
            self.alu(AluOp::Or, Reg::R1, Operand::Reg(Reg::R2));
            self.store_u64(Reg::R7, to + 8 * word, Reg::R1);
        }
    }
}

// The words to find after the first, each with its mask: known now, or
// where they are in scratch.
enum Rest {
    Known(Vec<(u64, u64)>),
    InScratch(Vec<(i16, i16)>),
}
