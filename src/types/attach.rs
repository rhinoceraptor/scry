//! Where a program attaches: the resolved form of a probe in a script.

use super::*;

/// What the program of a block is attached to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachPoint {
    Tracepoint {
        category: String,
        name: String,
        span: Span,
    },
    /// The entry or return of a kernel function.
    Function {
        function: String,
        /// The offset into the function in bytes, for
        /// `kprobe:FUNCTION+OFFSET`.
        into: u64,
        probe: FunctionProbe,
        /// The kernel module that has the function, if it isn't in the kernel
        /// itself and the module has BTF.
        module: Option<String>,
        /// The module named in the script, as in `kprobe:MODULE:FUNCTION`,
        /// whether or not it has BTF. This can also be [`target::KERNEL`].
        named_module: Option<String>,
        span: Span,
    },
    /// `fentry:bpf:NAME` or `fexit:bpf:NAME`: the entry, or the return if
    /// `ret`, of a function in a BPF program that was loaded before the run.
    BpfProgram {
        function: String,
        /// The ID of the program, and the type ID of the function in the
        /// program's BTF.
        program: u32,
        type_id: u32,
        ret: bool,
        span: Span,
    },
    /// `usdt:BINARY:PROVIDER:NAME`: one site of a USDT probe, `offset` bytes
    /// into the file.
    Usdt {
        binary: String,
        provider: String,
        name: String,
        offset: u64,
        /// The offset in the file of the probe's semaphore, if it has one. The
        /// kernel raises the semaphore while the probe is attached.
        semaphore: Option<u64>,
        span: Span,
    },
    /// `profile:hz:N` and the other `profile` probes: a timer on every CPU.
    Profile { rate: ProfileRate, span: Span },
    /// `rawtracepoint:NAME`: a tracepoint, which reads the arguments passed by
    /// the kernel instead of the record that is made from them.
    RawTracepoint {
        name: String,
        /// The kernel module that has the tracepoint, if it isn't in the
        /// kernel itself.
        module: Option<String>,
        span: Span,
    },
    /// `iter:NAME`: runs once for every kernel object of a kind, when the run
    /// starts.
    Iter {
        iterator: IteratorKind,
        /// The offsets of the object and its task in the program's context,
        /// and of the process ID in the task, as in [`iterators::Context`].
        object: u32,
        task: u32,
        tgid: u32,
        span: Span,
    },
    /// `software:EVENT:N` or `hardware:EVENT:N`: fires on each CPU after every
    /// `period` events.
    Event {
        kind: EventKind,
        event: &'static Event,
        period: u64,
        span: Span,
    },
    /// `uprobe:BINARY:SYMBOL`, or `uretprobe:...` if `ret`: a function in a
    /// program or library, `offset` bytes into the file.
    User {
        binary: String,
        /// The function, or the address if there is no symbol for it.
        symbol: String,
        /// The offset into the function in bytes, for
        /// `uprobe:BINARY:SYMBOL+OFFSET`.
        into: u64,
        /// The address in the file, if the script gives one, as in
        /// `uprobe:BINARY:0xADDRESS`.
        address: Option<u64>,
        offset: u64,
        ret: bool,
        span: Span,
    },
}

/// How often a profile probe fires on each CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRate {
    /// This many times a second, which the kernel spreads evenly.
    Hz(u64),
    /// Once every this many nanoseconds of CPU time.
    Period(u64),
}

/// The most times per second that a profile probe may fire on each CPU.
pub const MAX_PROFILE_HZ: u64 = 1000;

/// The ways to trace a kernel function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionProbe {
    /// A kprobe at the entry of the function. It reads the arguments from the
    /// registers that they are passed in.
    Kprobe,
    /// A kprobe at the return of the function. It can only read the return
    /// value.
    Kretprobe,
    /// A BPF trampoline at the entry of the function. This is cheaper than a
    /// kprobe, and can read every argument.
    Fentry,
    /// A trampoline at the return of the function. It can read the arguments
    /// and the return value.
    Fexit,
}

impl FunctionProbe {
    pub fn name(self) -> &'static str {
        match self {
            FunctionProbe::Kprobe => "kprobe",
            FunctionProbe::Kretprobe => "kretprobe",
            FunctionProbe::Fentry => "fentry",
            FunctionProbe::Fexit => "fexit",
        }
    }

    pub fn from_name(name: &str) -> Option<FunctionProbe> {
        [
            FunctionProbe::Kprobe,
            FunctionProbe::Kretprobe,
            FunctionProbe::Fentry,
            FunctionProbe::Fexit,
        ]
        .into_iter()
        .find(|p| p.name() == name)
    }

    /// Whether each program can only be attached to a single function. This is
    /// the case for trampolines, which are loaded for their function.
    pub fn one_function_per_program(self) -> bool {
        matches!(self, FunctionProbe::Fentry | FunctionProbe::Fexit)
    }
}

// Formats a place in a function as in a stack frame, such as `vfs_read+0x1f`.
// At the start of the function, this is only its name.
pub(super) fn with_offset(function: &str, into: u64) -> String {
    if into == 0 {
        function.to_string()
    } else {
        format!("{function}+{into:#x}")
    }
}

impl AttachPoint {
    /// The name of the probe as in a script, such as
    /// `tracepoint:sched:sched_switch` or `kprobe:vfs_read`.
    pub fn name(&self) -> String {
        match self {
            AttachPoint::Tracepoint { category, name, .. } => {
                format!("tracepoint:{category}:{name}")
            }
            AttachPoint::Function {
                function,
                into,
                probe,
                named_module,
                ..
            } => {
                let function = with_offset(function, *into);
                match named_module {
                    Some(module) => format!("{}:{module}:{function}", probe.name()),
                    None => format!("{}:{function}", probe.name()),
                }
            }
            AttachPoint::BpfProgram {
                function, program, ..
            } => format!("{}:bpf:{program}:{function}", self.kind()),
            AttachPoint::User {
                binary,
                symbol,
                into,
                address,
                ret,
                ..
            } => format!(
                "{}:{binary}:{}",
                if *ret { "uretprobe" } else { "uprobe" },
                match address {
                    Some(address) => format!("{address:#x}"),
                    None => with_offset(symbol, *into),
                }
            ),
            AttachPoint::Usdt {
                binary,
                provider,
                name,
                ..
            } => format!("usdt:{binary}:{provider}:{name}"),
            AttachPoint::RawTracepoint { name, .. } => format!("rawtracepoint:{name}"),
            AttachPoint::Iter { iterator, .. } => format!("iter:{}", iterator.name()),
            AttachPoint::Event {
                kind,
                event,
                period,
                ..
            } => format!("{}:{}:{period}", kind.name(), event.name),
            AttachPoint::Profile { rate, .. } => match *rate {
                ProfileRate::Hz(hz) => format!("profile:hz:{hz}"),
                ProfileRate::Period(ns) if ns % 1_000_000_000 == 0 => {
                    format!("profile:s:{}", ns / 1_000_000_000)
                }
                ProfileRate::Period(ns) if ns % 1_000_000 == 0 => {
                    format!("profile:ms:{}", ns / 1_000_000)
                }
                ProfileRate::Period(ns) => format!("profile:us:{}", ns / 1000),
            },
        }
    }

    /// Whether each attach point of this kind needs its own program.
    /// Trampolines are loaded for one function, raw tracepoint programs for
    /// one tracepoint, and iterators for one kind of object. For USDT, each
    /// site has its arguments in different places.
    pub fn one_per_program(&self) -> bool {
        match self {
            AttachPoint::Function { probe, .. } => probe.one_function_per_program(),
            AttachPoint::Usdt { .. }
            | AttachPoint::BpfProgram { .. }
            | AttachPoint::RawTracepoint { .. }
            | AttachPoint::Iter { .. } => true,
            _ => false,
        }
    }

    /// The probe in the script that this came from.
    pub fn span(&self) -> Span {
        match self {
            AttachPoint::Tracepoint { span, .. }
            | AttachPoint::Function { span, .. }
            | AttachPoint::BpfProgram { span, .. }
            | AttachPoint::User { span, .. }
            | AttachPoint::Usdt { span, .. }
            | AttachPoint::Event { span, .. }
            | AttachPoint::RawTracepoint { span, .. }
            | AttachPoint::Iter { span, .. }
            | AttachPoint::Profile { span, .. } => *span,
        }
    }

    /// The kind of probe, such as `tracepoint`. All attach points of a program
    /// have the same kind, because each kind has a different context.
    pub fn kind(&self) -> &'static str {
        match self {
            AttachPoint::Tracepoint { .. } => "tracepoint",
            AttachPoint::Function { probe, .. } => probe.name(),
            AttachPoint::BpfProgram { ret: false, .. } => "fentry",
            AttachPoint::BpfProgram { ret: true, .. } => "fexit",
            AttachPoint::User { ret: false, .. } => "uprobe",
            AttachPoint::User { ret: true, .. } => "uretprobe",
            AttachPoint::Usdt { .. } => "usdt",
            AttachPoint::Profile { .. } => "profile",
            AttachPoint::Event { kind, .. } => kind.name(),
            AttachPoint::RawTracepoint { .. } => "rawtracepoint",
            AttachPoint::Iter { .. } => "iter",
        }
    }
}
