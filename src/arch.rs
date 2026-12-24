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

/// The byte offset in `struct pt_regs` of the register an assembler calls
/// `name`, such as `rdi` or `edi` on x86_64 and `x0` or `w0` on aarch64.
/// Narrower names give the same offset: their bits are at the start of the
/// register on these little-endian machines.
pub fn register_offset(name: &str) -> Option<u32> {
    imp::register_offset(name)
}

#[cfg(target_arch = "x86_64")]
mod imp {
    // struct pt_regs: r15 r14 r13 r12 bp bx r11 r10 r9 r8 ax cx dx si di
    // orig_ax ip cs flags sp ss, 8 bytes each. Arguments go in di, si, dx,
    // cx, r8, r9, and the return value comes back in ax.
    pub const ARG_OFFSETS: [u32; 6] = [112, 104, 96, 88, 72, 64];
    pub const RETVAL_OFFSET: u32 = 80;

    // Each register's names, widest first, and its offset.
    const REGISTERS: [(&[&str], u32); 17] = [
        (&["rax", "eax", "ax", "al"], 80),
        (&["rbx", "ebx", "bx", "bl"], 40),
        (&["rcx", "ecx", "cx", "cl"], 88),
        (&["rdx", "edx", "dx", "dl"], 96),
        (&["rsi", "esi", "si", "sil"], 104),
        (&["rdi", "edi", "di", "dil"], 112),
        (&["rbp", "ebp", "bp", "bpl"], 32),
        (&["rsp", "esp", "sp", "spl"], 152),
        (&["r8", "r8d", "r8w", "r8b"], 72),
        (&["r9", "r9d", "r9w", "r9b"], 64),
        (&["r10", "r10d", "r10w", "r10b"], 56),
        (&["r11", "r11d", "r11w", "r11b"], 48),
        (&["r12", "r12d", "r12w", "r12b"], 24),
        (&["r13", "r13d", "r13w", "r13b"], 16),
        (&["r14", "r14d", "r14w", "r14b"], 8),
        (&["r15", "r15d", "r15w", "r15b"], 0),
        (&["rip"], 128),
    ];

    pub fn register_offset(name: &str) -> Option<u32> {
        REGISTERS
            .iter()
            .find(|(names, _)| names.contains(&name))
            .map(|(_, offset)| *offset)
    }
}

#[cfg(target_arch = "aarch64")]
mod imp {
    // struct user_pt_regs: regs[31], sp, pc, pstate. Arguments go in x0-x7,
    // and the return value comes back in x0.
    pub const ARG_OFFSETS: [u32; 8] = [0, 8, 16, 24, 32, 40, 48, 56];
    pub const RETVAL_OFFSET: u32 = 0;

    pub fn register_offset(name: &str) -> Option<u32> {
        match name {
            "sp" => return Some(248),
            "pc" => return Some(256),
            _ => {}
        }
        let number: u32 = name.strip_prefix(['x', 'w'])?.parse().ok()?;
        (number <= 30).then_some(8 * number)
    }
}
