//! The differences between the architectures we support, such as where a
//! function's arguments and return value are in `struct pt_regs`.
//!
//! scry compiles scripts on the machine being traced, so the architecture is
//! always the one this binary was built for.

/// An architecture that scry supports. Only remote mode needs this, to choose
/// which build of scry to send to a host. Everything else in this module is
/// about the architecture this binary was built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    /// The architecture this binary was built for.
    pub const NATIVE: Arch = if cfg!(target_arch = "x86_64") {
        Arch::X86_64
    } else {
        Arch::Aarch64
    };

    /// Returns the architecture that `uname -m` calls `name`, or `None` if
    /// scry doesn't support it.
    pub fn from_uname(name: &str) -> Option<Arch> {
        match name {
            "x86_64" => Some(Arch::X86_64),
            "aarch64" => Some(Arch::Aarch64),
            _ => None,
        }
    }

    /// The name of the architecture, as printed by `uname -m`.
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }

    /// Returns the architecture of an ELF file from the `e_machine` field of
    /// its header, or `None` if scry doesn't support it.
    pub fn from_elf_machine(machine: object::elf::Machine) -> Option<Arch> {
        match machine {
            object::elf::EM_X86_64 => Some(Arch::X86_64),
            object::elf::EM_AARCH64 => Some(Arch::Aarch64),
            _ => None,
        }
    }
}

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

/// The byte offset in `struct pt_regs` of the register called `name` in
/// assembly, such as `rdi` or `edi` on x86_64 and `x0` or `w0` on aarch64. The
/// names for part of a register give the same offset as the whole register,
/// because both architectures are little-endian and the low bits come first.
pub fn register_offset(name: &str) -> Option<u32> {
    imp::register_offset(name)
}

/// The byte offset in `struct pt_regs` of a whole 64-bit register, for
/// `reg("rax")`. A name for part of a register, such as `eax`, is refused,
/// because reading it would return all 64 bits.
pub fn whole_register_offset(name: &str) -> Option<u32> {
    imp::whole_register_offset(name)
}

/// The names accepted by [`whole_register_offset`], for error messages.
pub const WHOLE_REGISTERS: &str = imp::WHOLE_REGISTERS;

/// The size of an instruction, on architectures where all instructions are the
/// same size. Every instruction then starts at a multiple of it.
pub const INSTRUCTION_SIZE: Option<u64> = imp::INSTRUCTION_SIZE;

/// The length of the instruction at the start of `code`, or `None` if it isn't
/// a valid instruction. `bits` is 32 or 64, for the kind of program.
pub fn instruction_len(code: &[u8], bits: u32) -> Option<usize> {
    imp::instruction_len(code, bits)
}

#[cfg(target_arch = "x86_64")]
mod imp {
    // struct pt_regs: r15 r14 r13 r12 bp bx r11 r10 r9 r8 ax cx dx si di
    // orig_ax ip cs flags sp ss, 8 bytes each. Arguments go in di, si, dx,
    // cx, r8, r9, and the return value comes back in ax.
    pub const ARG_OFFSETS: [u32; 6] = [112, 104, 96, 88, 72, 64];
    pub const RETVAL_OFFSET: u32 = 80;

    pub const INSTRUCTION_SIZE: Option<u64> = None;

    pub fn instruction_len(code: &[u8], bits: u32) -> Option<usize> {
        use iced_x86::{Decoder, DecoderOptions};
        const LONGEST: usize = 15;
        let code = &code[..code.len().min(LONGEST)];
        let instruction = Decoder::new(bits, code, DecoderOptions::NONE).decode();
        (!instruction.is_invalid()).then_some(instruction.len())
    }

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

    pub const WHOLE_REGISTERS: &str =
        "rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8 to r15, rip and rflags";

    pub fn whole_register_offset(name: &str) -> Option<u32> {
        if name == "rflags" {
            return Some(144);
        }
        REGISTERS
            .iter()
            .find(|(names, _)| names[0] == name)
            .map(|(_, offset)| *offset)
    }
}

#[cfg(target_arch = "aarch64")]
mod imp {
    // struct user_pt_regs: regs[31], sp, pc, pstate. Arguments go in x0-x7,
    // and the return value comes back in x0.
    pub const ARG_OFFSETS: [u32; 8] = [0, 8, 16, 24, 32, 40, 48, 56];
    pub const RETVAL_OFFSET: u32 = 0;
    pub const INSTRUCTION_SIZE: Option<u64> = Some(4);

    pub fn instruction_len(code: &[u8], _bits: u32) -> Option<usize> {
        (code.len() >= 4).then_some(4)
    }

    pub fn register_offset(name: &str) -> Option<u32> {
        match name {
            "sp" => return Some(248),
            "pc" => return Some(256),
            _ => {}
        }
        let number: u32 = name.strip_prefix(['x', 'w'])?.parse().ok()?;
        (number <= 30).then_some(8 * number)
    }

    pub const WHOLE_REGISTERS: &str = "x0 to x30, sp, pc and pstate";

    pub fn whole_register_offset(name: &str) -> Option<u32> {
        match name {
            "pstate" => Some(264),
            name if name.starts_with('w') => None,
            name => register_offset(name),
        }
    }
}

/// How many clock ticks per second the kernel uses for process start times in
/// `/proc/PID/stat` (`USER_HZ`). It is 100 on both architectures, whatever the
/// kernel's own tick rate.
pub const USER_HZ: u64 = 100;

/// Native Linux syscall IDs on the traced host. The two ABIs share the
/// range starting at 424. Reserved slots and unknown IDs stay numeric.
pub fn syscall_name(id: u64) -> Option<&'static str> {
    let id = usize::try_from(id).ok()?;
    let name = if id >= 424 {
        COMMON_SYSCALLS.get(id - 424)?
    } else {
        NATIVE_SYSCALLS.get(id)?
    };
    (!name.is_empty()).then_some(*name)
}

// Linux UAPI __NR_* numbers from linux-raw-sys 0.12.1 through 469,
// then the shared numbers in Linux 7.3 asm-generic/unistd.h.
// Each row starts at the indicated syscall number.
#[cfg(target_arch = "x86_64")]
#[rustfmt::skip]
const NATIVE_SYSCALLS: [&str; 336] = [
    /*   0 */ "read", "write", "open", "close", "stat",
    /*   5 */ "fstat", "lstat", "poll", "lseek", "mmap",
    /*  10 */ "mprotect", "munmap", "brk", "rt_sigaction", "rt_sigprocmask",
    /*  15 */ "rt_sigreturn", "ioctl", "pread64", "pwrite64", "readv",
    /*  20 */ "writev", "access", "pipe", "select", "sched_yield",
    /*  25 */ "mremap", "msync", "mincore", "madvise", "shmget",
    /*  30 */ "shmat", "shmctl", "dup", "dup2", "pause",
    /*  35 */ "nanosleep", "getitimer", "alarm", "setitimer", "getpid",
    /*  40 */ "sendfile", "socket", "connect", "accept", "sendto",
    /*  45 */ "recvfrom", "sendmsg", "recvmsg", "shutdown", "bind",
    /*  50 */ "listen", "getsockname", "getpeername", "socketpair", "setsockopt",
    /*  55 */ "getsockopt", "clone", "fork", "vfork", "execve",
    /*  60 */ "exit", "wait4", "kill", "uname", "semget",
    /*  65 */ "semop", "semctl", "shmdt", "msgget", "msgsnd",
    /*  70 */ "msgrcv", "msgctl", "fcntl", "flock", "fsync",
    /*  75 */ "fdatasync", "truncate", "ftruncate", "getdents", "getcwd",
    /*  80 */ "chdir", "fchdir", "rename", "mkdir", "rmdir",
    /*  85 */ "creat", "link", "unlink", "symlink", "readlink",
    /*  90 */ "chmod", "fchmod", "chown", "fchown", "lchown",
    /*  95 */ "umask", "gettimeofday", "getrlimit", "getrusage", "sysinfo",
    /* 100 */ "times", "ptrace", "getuid", "syslog", "getgid",
    /* 105 */ "setuid", "setgid", "geteuid", "getegid", "setpgid",
    /* 110 */ "getppid", "getpgrp", "setsid", "setreuid", "setregid",
    /* 115 */ "getgroups", "setgroups", "setresuid", "getresuid", "setresgid",
    /* 120 */ "getresgid", "getpgid", "setfsuid", "setfsgid", "getsid",
    /* 125 */ "capget", "capset", "rt_sigpending", "rt_sigtimedwait", "rt_sigqueueinfo",
    /* 130 */ "rt_sigsuspend", "sigaltstack", "utime", "mknod", "uselib",
    /* 135 */ "personality", "ustat", "statfs", "fstatfs", "sysfs",
    /* 140 */ "getpriority", "setpriority", "sched_setparam", "sched_getparam", "sched_setscheduler",
    /* 145 */ "sched_getscheduler", "sched_get_priority_max", "sched_get_priority_min", "sched_rr_get_interval", "mlock",
    /* 150 */ "munlock", "mlockall", "munlockall", "vhangup", "modify_ldt",
    /* 155 */ "pivot_root", "_sysctl", "prctl", "arch_prctl", "adjtimex",
    /* 160 */ "setrlimit", "chroot", "sync", "acct", "settimeofday",
    /* 165 */ "mount", "umount2", "swapon", "swapoff", "reboot",
    /* 170 */ "sethostname", "setdomainname", "iopl", "ioperm", "create_module",
    /* 175 */ "init_module", "delete_module", "get_kernel_syms", "query_module", "quotactl",
    /* 180 */ "nfsservctl", "getpmsg", "putpmsg", "afs_syscall", "tuxcall",
    /* 185 */ "security", "gettid", "readahead", "setxattr", "lsetxattr",
    /* 190 */ "fsetxattr", "getxattr", "lgetxattr", "fgetxattr", "listxattr",
    /* 195 */ "llistxattr", "flistxattr", "removexattr", "lremovexattr", "fremovexattr",
    /* 200 */ "tkill", "time", "futex", "sched_setaffinity", "sched_getaffinity",
    /* 205 */ "set_thread_area", "io_setup", "io_destroy", "io_getevents", "io_submit",
    /* 210 */ "io_cancel", "get_thread_area", "lookup_dcookie", "epoll_create", "epoll_ctl_old",
    /* 215 */ "epoll_wait_old", "remap_file_pages", "getdents64", "set_tid_address", "restart_syscall",
    /* 220 */ "semtimedop", "fadvise64", "timer_create", "timer_settime", "timer_gettime",
    /* 225 */ "timer_getoverrun", "timer_delete", "clock_settime", "clock_gettime", "clock_getres",
    /* 230 */ "clock_nanosleep", "exit_group", "epoll_wait", "epoll_ctl", "tgkill",
    /* 235 */ "utimes", "vserver", "mbind", "set_mempolicy", "get_mempolicy",
    /* 240 */ "mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive", "mq_notify",
    /* 245 */ "mq_getsetattr", "kexec_load", "waitid", "add_key", "request_key",
    /* 250 */ "keyctl", "ioprio_set", "ioprio_get", "inotify_init", "inotify_add_watch",
    /* 255 */ "inotify_rm_watch", "migrate_pages", "openat", "mkdirat", "mknodat",
    /* 260 */ "fchownat", "futimesat", "newfstatat", "unlinkat", "renameat",
    /* 265 */ "linkat", "symlinkat", "readlinkat", "fchmodat", "faccessat",
    /* 270 */ "pselect6", "ppoll", "unshare", "set_robust_list", "get_robust_list",
    /* 275 */ "splice", "tee", "sync_file_range", "vmsplice", "move_pages",
    /* 280 */ "utimensat", "epoll_pwait", "signalfd", "timerfd_create", "eventfd",
    /* 285 */ "fallocate", "timerfd_settime", "timerfd_gettime", "accept4", "signalfd4",
    /* 290 */ "eventfd2", "epoll_create1", "dup3", "pipe2", "inotify_init1",
    /* 295 */ "preadv", "pwritev", "rt_tgsigqueueinfo", "perf_event_open", "recvmmsg",
    /* 300 */ "fanotify_init", "fanotify_mark", "prlimit64", "name_to_handle_at", "open_by_handle_at",
    /* 305 */ "clock_adjtime", "syncfs", "sendmmsg", "setns", "getcpu",
    /* 310 */ "process_vm_readv", "process_vm_writev", "kcmp", "finit_module", "sched_setattr",
    /* 315 */ "sched_getattr", "renameat2", "seccomp", "getrandom", "memfd_create",
    /* 320 */ "kexec_file_load", "bpf", "execveat", "userfaultfd", "membarrier",
    /* 325 */ "mlock2", "copy_file_range", "preadv2", "pwritev2", "pkey_mprotect",
    /* 330 */ "pkey_alloc", "pkey_free", "statx", "io_pgetevents", "rseq",
    /* 335 */ "uretprobe",
];

#[cfg(target_arch = "aarch64")]
#[rustfmt::skip]
const NATIVE_SYSCALLS: [&str; 295] = [
    /*   0 */ "io_setup", "io_destroy", "io_submit", "io_cancel", "io_getevents",
    /*   5 */ "setxattr", "lsetxattr", "fsetxattr", "getxattr", "lgetxattr",
    /*  10 */ "fgetxattr", "listxattr", "llistxattr", "flistxattr", "removexattr",
    /*  15 */ "lremovexattr", "fremovexattr", "getcwd", "lookup_dcookie", "eventfd2",
    /*  20 */ "epoll_create1", "epoll_ctl", "epoll_pwait", "dup", "dup3",
    /*  25 */ "fcntl", "inotify_init1", "inotify_add_watch", "inotify_rm_watch", "ioctl",
    /*  30 */ "ioprio_set", "ioprio_get", "flock", "mknodat", "mkdirat",
    /*  35 */ "unlinkat", "symlinkat", "linkat", "renameat", "umount2",
    /*  40 */ "mount", "pivot_root", "nfsservctl", "statfs", "fstatfs",
    /*  45 */ "truncate", "ftruncate", "fallocate", "faccessat", "chdir",
    /*  50 */ "fchdir", "chroot", "fchmod", "fchmodat", "fchownat",
    /*  55 */ "fchown", "openat", "close", "vhangup", "pipe2",
    /*  60 */ "quotactl", "getdents64", "lseek", "read", "write",
    /*  65 */ "readv", "writev", "pread64", "pwrite64", "preadv",
    /*  70 */ "pwritev", "sendfile", "pselect6", "ppoll", "signalfd4",
    /*  75 */ "vmsplice", "splice", "tee", "readlinkat", "newfstatat",
    /*  80 */ "fstat", "sync", "fsync", "fdatasync", "sync_file_range",
    /*  85 */ "timerfd_create", "timerfd_settime", "timerfd_gettime", "utimensat", "acct",
    /*  90 */ "capget", "capset", "personality", "exit", "exit_group",
    /*  95 */ "waitid", "set_tid_address", "unshare", "futex", "set_robust_list",
    /* 100 */ "get_robust_list", "nanosleep", "getitimer", "setitimer", "kexec_load",
    /* 105 */ "init_module", "delete_module", "timer_create", "timer_gettime", "timer_getoverrun",
    /* 110 */ "timer_settime", "timer_delete", "clock_settime", "clock_gettime", "clock_getres",
    /* 115 */ "clock_nanosleep", "syslog", "ptrace", "sched_setparam", "sched_setscheduler",
    /* 120 */ "sched_getscheduler", "sched_getparam", "sched_setaffinity", "sched_getaffinity", "sched_yield",
    /* 125 */ "sched_get_priority_max", "sched_get_priority_min", "sched_rr_get_interval", "restart_syscall", "kill",
    /* 130 */ "tkill", "tgkill", "sigaltstack", "rt_sigsuspend", "rt_sigaction",
    /* 135 */ "rt_sigprocmask", "rt_sigpending", "rt_sigtimedwait", "rt_sigqueueinfo", "rt_sigreturn",
    /* 140 */ "setpriority", "getpriority", "reboot", "setregid", "setgid",
    /* 145 */ "setreuid", "setuid", "setresuid", "getresuid", "setresgid",
    /* 150 */ "getresgid", "setfsuid", "setfsgid", "times", "setpgid",
    /* 155 */ "getpgid", "getsid", "setsid", "getgroups", "setgroups",
    /* 160 */ "uname", "sethostname", "setdomainname", "getrlimit", "setrlimit",
    /* 165 */ "getrusage", "umask", "prctl", "getcpu", "gettimeofday",
    /* 170 */ "settimeofday", "adjtimex", "getpid", "getppid", "getuid",
    /* 175 */ "geteuid", "getgid", "getegid", "gettid", "sysinfo",
    /* 180 */ "mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive", "mq_notify",
    /* 185 */ "mq_getsetattr", "msgget", "msgctl", "msgrcv", "msgsnd",
    /* 190 */ "semget", "semctl", "semtimedop", "semop", "shmget",
    /* 195 */ "shmctl", "shmat", "shmdt", "socket", "socketpair",
    /* 200 */ "bind", "listen", "accept", "connect", "getsockname",
    /* 205 */ "getpeername", "sendto", "recvfrom", "setsockopt", "getsockopt",
    /* 210 */ "shutdown", "sendmsg", "recvmsg", "readahead", "brk",
    /* 215 */ "munmap", "mremap", "add_key", "request_key", "keyctl",
    /* 220 */ "clone", "execve", "mmap", "fadvise64", "swapon",
    /* 225 */ "swapoff", "mprotect", "msync", "mlock", "munlock",
    /* 230 */ "mlockall", "munlockall", "mincore", "madvise", "remap_file_pages",
    /* 235 */ "mbind", "get_mempolicy", "set_mempolicy", "migrate_pages", "move_pages",
    /* 240 */ "rt_tgsigqueueinfo", "perf_event_open", "accept4", "recvmmsg", "",
    /* 245 */ "", "", "", "", "",
    /* 250 */ "", "", "", "", "",
    /* 255 */ "", "", "", "", "",
    /* 260 */ "wait4", "prlimit64", "fanotify_init", "fanotify_mark", "name_to_handle_at",
    /* 265 */ "open_by_handle_at", "clock_adjtime", "syncfs", "setns", "sendmmsg",
    /* 270 */ "process_vm_readv", "process_vm_writev", "kcmp", "finit_module", "sched_setattr",
    /* 275 */ "sched_getattr", "renameat2", "seccomp", "getrandom", "memfd_create",
    /* 280 */ "bpf", "execveat", "userfaultfd", "membarrier", "mlock2",
    /* 285 */ "copy_file_range", "preadv2", "pwritev2", "pkey_mprotect", "pkey_alloc",
    /* 290 */ "pkey_free", "statx", "io_pgetevents", "rseq", "kexec_file_load",
];

#[rustfmt::skip]
const COMMON_SYSCALLS: [&str; 49] = [
    /* 424 */ "pidfd_send_signal", "io_uring_setup", "io_uring_enter", "io_uring_register", "open_tree",
    /* 429 */ "move_mount", "fsopen", "fsconfig", "fsmount", "fspick",
    /* 434 */ "pidfd_open", "clone3", "close_range", "openat2", "pidfd_getfd",
    /* 439 */ "faccessat2", "process_madvise", "epoll_pwait2", "mount_setattr", "quotactl_fd",
    /* 444 */ "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self", "memfd_secret", "process_mrelease",
    /* 449 */ "futex_waitv", "set_mempolicy_home_node", "cachestat", "fchmodat2", "map_shadow_stack",
    /* 454 */ "futex_wake", "futex_wait", "futex_requeue", "statmount", "listmount",
    /* 459 */ "lsm_get_self_attr", "lsm_set_self_attr", "lsm_list_modules", "mseal", "setxattrat",
    /* 464 */ "getxattrat", "listxattrat", "removexattrat", "open_tree_attr", "file_getattr",
    /* 469 */ "file_setattr", "listns", "rseq_slice_yield", "fchroot",
];

#[test]
fn syscall_ids_match_the_target() {
    for (id, name) in [
        (libc::SYS_read, "read"),
        (libc::SYS_getpid, "getpid"),
        (libc::SYS_openat, "openat"),
        (libc::SYS_openat2, "openat2"),
    ] {
        assert_eq!(syscall_name(id as u64), Some(name));
    }
    assert_eq!(syscall_name(400), None);
    assert_eq!(syscall_name(u64::MAX), None);
}
