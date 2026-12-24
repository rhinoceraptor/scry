//! What differs between the architectures we support: where a kprobe finds
//! a function's arguments and return value in `struct pt_regs`.
//!
//! creeprs compiles on the machine it traces, so the architecture is the one
//! this binary was built for.

/// The byte offset in `struct pt_regs` of the register holding argument
/// `index` (from 0) at a function's entry, for the arguments passed in
/// registers.
pub fn arg_offset(index: usize) -> Option<u32> {
    imp::ARG_OFFSETS.get(index).copied()
}

/// The byte offset in `struct pt_regs` of the return value, at a function's
/// return.
pub const RETVAL_OFFSET: u32 = imp::RETVAL_OFFSET;

/// How many arguments are passed in registers.
pub const REGISTER_ARGS: usize = imp::ARG_OFFSETS.len();

#[cfg(target_arch = "x86_64")]
mod imp {
    // struct pt_regs: r15 r14 r13 r12 bp bx r11 r10 r9 r8 ax cx dx si di
    // orig_ax ip cs flags sp ss, 8 bytes each. Arguments go in di, si, dx,
    // cx, r8, r9, and the return value comes back in ax.
    pub const ARG_OFFSETS: [u32; 6] = [112, 104, 96, 88, 72, 64];
    pub const RETVAL_OFFSET: u32 = 80;
}

#[cfg(target_arch = "aarch64")]
mod imp {
    // struct user_pt_regs: regs[31], sp, pc, pstate. Arguments go in x0-x7,
    // and the return value comes back in x0.
    pub const ARG_OFFSETS: [u32; 8] = [0, 8, 16, 24, 32, 40, 48, 56];
    pub const RETVAL_OFFSET: u32 = 0;
}
