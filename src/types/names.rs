//! The names of the language's builtins, functions and probes.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    /// The process ID (the kernel's tgid).
    Pid,
    /// The thread ID (the kernel's pid).
    Tid,
    /// The thread's name, up to 16 bytes.
    Comm,
    /// The CPU the probe fired on.
    Cpu,
    /// Nanoseconds since boot, from `bpf_ktime_get_ns`.
    Nsecs,
    /// Nanoseconds since the run started.
    Elapsed,
    Uid,
    Gid,
    /// The cgroup v2 ID of the task.
    Cgroup,
    /// The current `struct task_struct *`. Its type comes from BTF, so
    /// `curtask->...` can read its members.
    CurTask,
    /// The name of the traced function. As with `probe`, the checker replaces
    /// this with a string constant.
    Func,
    /// The kernel stack, as a [`Type::Stack`].
    KStack,
    /// The user stack and process ID, as a [`Type::Stack`].
    UStack,
    /// A pseudo-random 32-bit number, from `bpf_get_prandom_u32`.
    Rand,
    /// The NUMA node of the CPU the probe fired on.
    NumaId,
    /// The kernel's `jiffies`, which counts ticks since boot.
    Jiffies,
    /// `pid(curr_ns)` and `tid(curr_ns)`: the process and thread IDs in
    /// scry's own PID namespace, or 0 for a task outside it.
    NsPid,
    NsTid,
    /// The process ID of the command started with `-c`. [`fill_cpid`] replaces
    /// this with a constant once the command has been started.
    Cpid,
    /// The name of the probe that fired, as in a script, such as
    /// `tracepoint:sched:sched_switch`. The checker replaces this with a
    /// string constant, so later stages never see it. If a block has several
    /// probes, the checker first splits it into one block per probe.
    Probe,
}

/// The length of `probe`'s string type, including the NUL. The names of real
/// tracepoints have at most about 60 bytes, and longer ones are refused.
pub const PROBE_LEN: usize = 64;

/// The length of `comm`, the kernel's `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;

pub(super) const BUILTINS: [(&str, Builtin, Type); 18] = [
    ("pid", Builtin::Pid, Type::U64),
    ("username", Builtin::Uid, Type::Formatted(Formatted::User)),
    ("nsecs", Builtin::Nsecs, Type::U64),
    ("elapsed", Builtin::Elapsed, Type::U64),
    ("uid", Builtin::Uid, Type::U64),
    ("gid", Builtin::Gid, Type::U64),
    ("cgroup", Builtin::Cgroup, Type::U64),
    ("func", Builtin::Func, Type::Str { len: PROBE_LEN }),
    ("kstack", Builtin::KStack, Type::KSTACK),
    ("ustack", Builtin::UStack, Type::USTACK),
    ("cpu", Builtin::Cpu, Type::U64),
    ("tid", Builtin::Tid, Type::U64),
    ("comm", Builtin::Comm, Type::Str { len: COMM_LEN }),
    ("probe", Builtin::Probe, Type::Str { len: PROBE_LEN }),
    ("rand", Builtin::Rand, Type::U64),
    ("numaid", Builtin::NumaId, Type::U64),
    ("jiffies", Builtin::Jiffies, Type::U64),
    ("cpid", Builtin::Cpid, Type::U64),
];

/// The builtins that are read from `curtask` using the kernel's types. Each
/// has its name, and the members of `struct task_struct` that lead to it.
pub(crate) const TASK_BUILTINS: [(&str, &[&str]); 4] = [
    ("ppid", &["real_parent", "tgid"]),
    ("pcomm", &["real_parent", "comm"]),
    ("leader_comm", &["group_leader", "comm"]),
    ("leader_tid", &["group_leader", "pid"]),
];

// The builtins that the checker handles by name, because they have no
// `Builtin` or their type depends on the probe.
const OTHER_BUILTINS: [&str; 3] = ["ncpus", "retval", "curtask"];

// Returns the name of every builtin, for messages.
pub(super) fn builtin_names() -> Vec<&'static str> {
    BUILTINS
        .iter()
        .map(|(name, ..)| *name)
        .chain(TASK_BUILTINS.iter().map(|(name, _)| *name))
        .chain(OTHER_BUILTINS)
        .collect()
}

/// Whether a bare name has a meaning in the language, as a builtin or another
/// name known to the checker. Probe groups and filters can't use such a name.
pub fn is_builtin_name(name: &str) -> bool {
    builtin_names().contains(&name) || matches!(name, "args" | "BEGIN" | "END" | "true" | "false")
}

/// Every function that a script can call.
pub const FUNCTIONS: [&str; 60] = [
    // Aggregates.
    "count",
    "sum",
    "min",
    "max",
    "avg",
    "stats",
    "hist",
    "lhist",
    "llhist",
    "tseries",
    // Actions.
    "printf",
    "errorf",
    "warnf",
    "print",
    "printa",
    "clear",
    "zero",
    "trunc",
    "normalize",
    "delete",
    "exit",
    // Values.
    "str",
    "buf",
    "ntop",
    "user_field",
    "kglobal",
    "syscall",
    "usym",
    "ksym",
    "kaddr",
    "strerror",
    "signal_name",
    "macaddr",
    "cgroup_path",
    "cgroupid",
    "reg",
    "kstack",
    "ustack",
    "kptr",
    "uptr",
    "uaddr",
    "getopt",
    "join",
    "strftime",
    "strncmp",
    "strlen",
    "strcontains",
    "strstr",
    "str_concat",
    "memcmp",
    "path",
    "socket_cookie",
    "len",
    "has_key",
    "bswap",
    "sizeof",
    "offsetof",
    "container_of",
    "is_err",
    "pton",
];

/// Functions that only appear inside `print()`: `print(open(PAIR))`.
pub const PAIR_FUNCTIONS: [&str; 1] = ["open"];

// Functions that are statements by themselves and have no value.
pub(super) const STATEMENTS: [&str; 11] = [
    "printf",
    "errorf",
    "warnf",
    "print",
    "printa",
    "clear",
    "zero",
    "trunc",
    "normalize",
    "delete",
    "exit",
];

/// How many bytes `str()` reads by default, followed by the most it can read.
pub const DEFAULT_STR_LEN: usize = 64;

pub const MAX_STR_LEN: usize = 256;

/// The default length of a `path()`. If a path is longer than the space for
/// it, the result is empty rather than shortened, so this is more than for
/// `str()`.
pub const DEFAULT_PATH_LEN: usize = 128;

// The kinds of probe, which can't be used as names of pairs.
pub(super) const PROBE_KINDS: [&str; 16] = [
    "iter",
    "rawtracepoint",
    "tracepoint",
    "kprobe",
    "kretprobe",
    "fentry",
    "fexit",
    "uprobe",
    "uretprobe",
    "usdt",
    "profile",
    "software",
    "hardware",
    "interval",
    "BEGIN",
    "END",
];
