//! `strlen()` and `str_concat()`.
//!
//! These work on strings copied into scratch, a word at a time and with no
//! loops: every offset is fixed when the program is generated. They rely on
//! every string being zero from its first NUL to the end of its space.

use super::*;

const LOW_BITS: u64 = 0x7f7f_7f7f_7f7f_7f7f;
const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
const ONES: u64 = 0x0101_0101_0101_0101;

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
}
