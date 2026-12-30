//! The IR between the typed tree and bytecode: BPF instructions that jump to
//! symbolic labels, each with a source span.
//!
//! Codegen emits instructions into a [`Builder`] without having to count them,
//! and [`Builder::finish`] turns the labels into jump offsets. The spans let
//! errors about a finished program, including the kernel verifier's, point at
//! the script.

use crate::codegen::insn::{Insn, JmpOp, Operand, Reg};
use crate::syntax::diagnostic::{Code, Diagnostic};
use crate::syntax::span::Span;

/// A jump target. [`Builder::label`] creates one and [`Builder::bind`] places
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label(usize);

#[derive(Debug, Clone, Copy)]
enum Op {
    Insn(Insn),
    /// An unconditional jump when `cond` is `None`.
    Jump {
        cond: Option<(JmpOp, Reg, Operand)>,
        target: Label,
    },
    Bind(Label),
}

/// Collects one program's instructions.
pub struct Builder {
    ops: Vec<(Op, Span)>,
    labels: usize,
    span: Span,
}

/// A finished program: its instructions and their spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lowered {
    pub insns: Vec<Insn>,
    /// One span per instruction, in the same order as `insns`.
    pub spans: Vec<Span>,
}

impl Builder {
    /// Starts a program. Instructions get `span` until [`Builder::set_span`]
    /// changes it.
    pub fn new(span: Span) -> Builder {
        Builder {
            ops: Vec::new(),
            labels: 0,
            span,
        }
    }

    /// Sets the span for instructions emitted from now on, and returns the
    /// previous one so the caller can restore it.
    pub fn set_span(&mut self, span: Span) -> Span {
        std::mem::replace(&mut self.span, span)
    }

    pub fn emit(&mut self, insn: Insn) {
        assert!(
            !matches!(insn, Insn::Ja { .. } | Insn::Jmp { .. }),
            "emit jumps with jump() or jump_if(), not as {insn:?}"
        );
        self.ops.push((Op::Insn(insn), self.span));
    }

    /// Creates a label. It must be bound exactly once before
    /// [`Builder::finish`].
    pub fn label(&mut self) -> Label {
        self.labels += 1;
        Label(self.labels - 1)
    }

    /// Places `label` at the next instruction.
    pub fn bind(&mut self, label: Label) {
        self.ops.push((Op::Bind(label), self.span));
    }

    pub fn jump(&mut self, target: Label) {
        self.ops.push((Op::Jump { cond: None, target }, self.span));
    }

    /// Jumps to `target` if `dst op src`.
    pub fn jump_if(&mut self, op: JmpOp, dst: Reg, src: Operand, target: Label) {
        let cond = Some((op, dst, src));
        self.ops.push((Op::Jump { cond, target }, self.span));
    }

    /// Resolves labels to jump offsets. Fails if a jump may be too far for the
    /// 16-bit offset field after the kernel has grown the instructions it
    /// spans, as counted by [`Insn::most_patched_slots`].
    ///
    /// # Panics
    ///
    /// Panics if a label was never bound, or bound twice. Either is a bug in
    /// codegen.
    pub fn finish(self) -> Result<Lowered, Diagnostic> {
        // First pass: find the slot that each label points to, and also which
        // slot that would be if every instruction before it had grown to its
        // largest size.
        let mut targets = vec![None; self.labels];
        let mut slot = 0;
        let mut patched = 0;
        for (op, _) in &self.ops {
            match op {
                Op::Insn(insn) => {
                    slot += insn.slots();
                    patched += insn.most_patched_slots();
                }
                Op::Jump { .. } => {
                    slot += 1;
                    patched += 1;
                }
                Op::Bind(label) => {
                    let old = targets[label.0].replace((slot, patched));
                    assert!(old.is_none(), "{label:?} bound twice");
                }
            }
        }

        // Second pass: emit the instructions. Each offset is counted from the
        // slot after the jump.
        let mut insns = Vec::new();
        let mut spans = Vec::new();
        let mut slot = 0;
        let mut patched = 0;
        for (op, span) in self.ops {
            let insn = match op {
                Op::Insn(insn) => insn,
                Op::Bind(_) => continue,
                Op::Jump { cond, target } => {
                    let (target, patched_target) =
                        targets[target.0].unwrap_or_else(|| panic!("{target:?} never bound"));
                    let too_far = || {
                        Diagnostic::new(
                            Code::ProgramTooLarge,
                            span,
                            "the program is too large: a jump spans more than 32767 \
                             instructions once the kernel has expanded them",
                        )
                    };
                    i16::try_from(patched_target as i64 - (patched as i64 + 1))
                        .map_err(|_| too_far())?;
                    let off =
                        i16::try_from(target as i64 - (slot as i64 + 1)).map_err(|_| too_far())?;
                    match cond {
                        None => Insn::Ja { off },
                        Some((op, dst, src)) => Insn::Jmp { op, dst, src, off },
                    }
                }
            };
            slot += insn.slots();
            patched += insn.most_patched_slots();
            insns.push(insn);
            spans.push(span);
        }
        Ok(Lowered { insns, spans })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::insn::AluOp;

    fn mov(dst: Reg, imm: i32) -> Insn {
        Insn::Alu64 {
            op: AluOp::Mov,
            dst,
            src: Operand::Imm(imm),
        }
    }

    fn listing(lowered: &Lowered) -> Vec<String> {
        lowered.insns.iter().map(Insn::to_string).collect()
    }

    #[test]
    fn resolves_forward_and_backward_jumps() {
        let mut b = Builder::new(Span::new(0, 0));
        let top = b.label();
        let end = b.label();
        b.bind(top);
        b.emit(mov(Reg::R0, 1));
        b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), end);
        b.jump(top);
        b.bind(end);
        b.emit(Insn::Exit);
        assert_eq!(
            listing(&b.finish().unwrap()),
            ["r0 = 1", "if r0 == 0 goto +1", "goto -3", "exit"]
        );
    }

    #[test]
    fn counts_two_slot_instructions() {
        let mut b = Builder::new(Span::new(0, 0));
        let end = b.label();
        b.jump(end);
        b.emit(Insn::LoadImm64 {
            dst: Reg::R0,
            imm: u64::MAX,
        });
        b.bind(end);
        b.emit(Insn::Exit);
        assert_eq!(listing(&b.finish().unwrap())[0], "goto +2");
    }

    #[test]
    fn records_a_span_per_instruction() {
        let mut b = Builder::new(Span::new(0, 1));
        let end = b.label();
        b.emit(mov(Reg::R0, 0));
        let previous = b.set_span(Span::new(5, 9));
        assert_eq!(previous, Span::new(0, 1));
        b.jump(end);
        b.bind(end);
        b.set_span(previous);
        b.emit(Insn::Exit);
        assert_eq!(
            b.finish().unwrap().spans,
            [Span::new(0, 1), Span::new(5, 9), Span::new(0, 1)]
        );
    }

    #[test]
    fn reports_jumps_that_are_too_far() {
        let mut b = Builder::new(Span::new(0, 0));
        let end = b.label();
        b.set_span(Span::new(3, 4));
        b.jump(end);
        b.set_span(Span::new(0, 0));
        for _ in 0..40_000 {
            b.emit(mov(Reg::R0, 0));
        }
        b.bind(end);
        let err = b.finish().unwrap_err();
        assert_eq!(err.code, Code::ProgramTooLarge);
        assert_eq!(err.span, Span::new(3, 4));
    }

    // 2,000 helper calls take 2,000 slots, but the kernel may grow each to 16,
    // which is too far for a jump across them.
    #[test]
    fn counts_jumps_at_the_size_the_kernel_may_grow_them_to() {
        let jump_over = |calls: usize| {
            let mut b = Builder::new(Span::new(0, 0));
            let end = b.label();
            b.jump(end);
            for _ in 0..calls {
                b.emit(Insn::Call(
                    crate::codegen::insn::BpfHelperFunction::KtimeGetNs,
                ));
            }
            b.bind(end);
            b.emit(Insn::Exit);
            b.finish()
        };
        assert!(jump_over(2047).is_ok());
        assert_eq!(jump_over(2048).unwrap_err().code, Code::ProgramTooLarge);
    }

    #[test]
    #[should_panic(expected = "never bound")]
    fn panics_on_unbound_labels() {
        let mut b = Builder::new(Span::new(0, 0));
        let nowhere = b.label();
        b.jump(nowhere);
        let _ = b.finish();
    }
}
