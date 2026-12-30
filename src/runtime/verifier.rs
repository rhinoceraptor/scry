//! The error for a program that the kernel's verifier refused.

use std::fmt;

use crate::codegen::Program;
use crate::syntax::span::Span;

/// The kernel's verifier refused a program. That is a bug in our code
/// generation rather than in the script. If the log says which instruction it
/// was, `span` points at the part of the script that the instruction came
/// from.
#[derive(Debug)]
pub struct VerifierRejected {
    pub program: String,
    pub span: Option<Span>,
    /// The error from the `bpf()` syscall.
    pub error: String,
    /// The verifier's full log.
    pub log: String,
}

impl VerifierRejected {
    pub(super) fn new(program: &Program, error: String, log: String) -> VerifierRejected {
        VerifierRejected {
            program: program.name.clone(),
            span: failing_span(program, &log),
            error,
            log,
        }
    }

    /// Whether the verifier gave up, rather than finding a fault. It follows
    /// every path through a program, and gives up when there are too many,
    /// which can also happen for a correct script. Loops are the most common
    /// cause. Linux 5.17 and later say "is too complex", and earlier versions
    /// "BPF program is too large".
    pub fn too_complex(&self) -> bool {
        ["is too complex", "BPF program is too large"]
            .iter()
            .any(|limit| self.log.contains(limit))
    }

    /// Whether the verifier refused `path()` in this function. The kernel only
    /// allows `bpf_d_path` in trampolines on a few functions. Its list of them
    /// can't be read, and differs between versions.
    pub fn path_not_allowed(&self) -> bool {
        self.log.contains("helper call is not allowed in probe")
    }
}

impl fmt::Display for VerifierRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.too_complex() {
            return write!(
                f,
                "the kernel's verifier gave up on program {:?} ({}): it has too many paths for it to follow\n\
                 loops multiply them, each pass of a loop counting again, so a shorter loop or a simpler body may help\n\
                 the verifier's log:\n{}",
                self.program,
                self.error,
                self.log.trim_end()
            );
        }
        if self.path_not_allowed() {
            return write!(
                f,
                "the kernel doesn't allow `path()` in the function this block traces\n\
                 it does in filp_close, dentry_open, vfs_getattr, vfs_truncate and vfs_fallocate, \
                 and on most kernels in security_file_open, security_file_permission and security_inode_getattr"
            );
        }
        write!(
            f,
            "the kernel's verifier rejected program {:?} ({})\n\
             this is a bug in scry; please report it with this log:\n{}",
            self.program,
            self.error,
            self.log.trim_end()
        )
    }
}

impl std::error::Error for VerifierRejected {}

// The verifier prints each instruction that it checks as `N: (opcode) ...`,
// where N is the slot. It stopped at the last one that it printed.
fn failing_span(program: &Program, log: &str) -> Option<Span> {
    let slot: usize = log
        .lines()
        .filter_map(|line| line.split_once(": (")?.0.trim().parse().ok())
        .next_back()?;
    let mut start = 0;
    for (insn, span) in program.linked() {
        if (start..start + insn.slots()).contains(&slot) {
            return Some(*span);
        }
        start += insn.slots();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::insn::{AluOp, Insn, Operand, Reg};

    #[test]
    fn finds_the_failing_instruction_in_a_verifier_log() {
        let mov = Insn::Alu64 {
            op: AluOp::Mov,
            dst: Reg::R0,
            src: Operand::Imm(0),
        };
        let program = Program {
            name: "p0".to_string(),
            insns: vec![
                mov,
                Insn::LoadImm64 {
                    dst: Reg::R1,
                    imm: 1 << 40,
                },
                mov,
                Insn::Exit,
            ],
            spans: vec![
                Span::new(0, 1),
                Span::new(2, 3),
                Span::new(4, 5),
                Span::new(6, 7),
            ],
            attach: Vec::new(),
            callbacks: Vec::new(),
        };
        let log = "0: R1=ctx() R10=fp0\n\
                   0: (b7) r0 = 0                ; R0_w=0\n\
                   1: (18) r1 = 0x10000000000\n\
                   3: (b7) r0 = 0\n\
                   R0 invalid mem access 'scalar'\n\
                   processed 4 insns\n";
        assert_eq!(failing_span(&program, log), Some(Span::new(4, 5)));
        // Slot 2 is the second half of the 64-bit load.
        assert_eq!(
            failing_span(&program, "2: (00) ???\n"),
            Some(Span::new(2, 3))
        );
        assert_eq!(failing_span(&program, "invalid argument\n"), None);
    }
}
