//! Proptest strategies that generate whole scripts, for the codegen property
//! tests and for the root test that loads generated scripts into a real
//! kernel.
//!
//! A script uses the probes listed in a [`Fields`], which also says what each
//! of them can read: [`FAKE`] for `FakeKernel`, or [`KERNEL`] for a real
//! kernel.

use proptest::prelude::*;

/// The probes that a block can attach to.
pub struct Fields {
    pub probes: &'static [Probe],
    /// The probe of the block that gives every map its type.
    pub prelude: &'static str,
}

/// One or more probes for a block, and what they can read besides the
/// builtins.
#[derive(Clone, Copy)]
pub struct Probe {
    pub attach: &'static str,
    /// Integer expressions: fields, arguments, struct members.
    pub ints: &'static [&'static str],
    /// String expressions.
    pub strings: &'static [&'static str],
}

// The arguments of `vfs_read` and `vfs_write`, as both the fake BTF and Linux
// have them: struct members through pointers, nested structs, the members of
// an anonymous union, and a pointer indexed by a variable.
const VFS_INTS: &[&str] = &[
    "args.count",
    "args.file->f_flags",
    "args.file->f_mode",
    "args.file->f_inode->i_ino",
    "uptr(args.file)->f_mode",
    "args.file->f_path.dentry->d_name.len",
    "args.file->f_path.dentry->d_name.name[$y]",
];
const VFS_STRINGS: &[&str] = &["str(args.file->f_path.dentry->d_name.name)"];

const KPROBES: [Probe; 5] = [
    Probe {
        attach: "kprobe:vfs_read",
        ints: VFS_INTS,
        strings: VFS_STRINGS,
    },
    Probe {
        attach: "kprobe:vfs_read, kprobe:vfs_write",
        ints: VFS_INTS,
        strings: VFS_STRINGS,
    },
    Probe {
        attach: "kretprobe:vfs_read",
        ints: &["retval"],
        strings: &[],
    },
    Probe {
        attach: "fentry:vfs_read",
        ints: VFS_INTS,
        strings: VFS_STRINGS,
    },
    Probe {
        attach: "fexit:vfs_read",
        ints: &[
            "retval",
            "args.count",
            "args.file->f_inode->i_ino",
            "args.file->f_path.dentry->d_name.name[$y]",
        ],
        strings: VFS_STRINGS,
    },
];

const FAKE_INTS: &[&str] = &["args.a", "args.b", "args.c", "args.big"];
const FAKE_STRINGS: &[&str] = &["str(args.path)", "args.name"];

/// The tracepoints of `FakeKernel`, with integers of several widths and signs,
/// and `vfs_read` and `vfs_write` from its BTF.
pub const FAKE: Fields = Fields {
    probes: &[
        Probe {
            attach: "tracepoint:a:b",
            ints: FAKE_INTS,
            strings: FAKE_STRINGS,
        },
        Probe {
            attach: "tracepoint:a:*",
            ints: FAKE_INTS,
            strings: FAKE_STRINGS,
        },
        Probe {
            attach: "tracepoint:a:b, tracepoint:other:b",
            ints: FAKE_INTS,
            strings: FAKE_STRINGS,
        },
        KPROBES[0],
        KPROBES[1],
        KPROBES[2],
        KPROBES[3],
        KPROBES[4],
    ],
    prelude: "tracepoint:a:c",
};

/// `openat`, `vfs_read` and `vfs_write` on a real kernel, on x86_64 and
/// arm64 alike.
pub const KERNEL: Fields = Fields {
    probes: &[
        Probe {
            attach: "tracepoint:syscalls:sys_enter_openat",
            ints: &["args.dfd", "args.flags", "args.mode", "args.__syscall_nr"],
            strings: &["str(args.filename)"],
        },
        KPROBES[0],
        KPROBES[1],
        KPROBES[2],
        KPROBES[3],
        KPROBES[4],
    ],
    prelude: "tracepoint:syscalls:sys_enter_close",
};

/// Generates a script of one to three blocks on the probes in `fields`, with
/// branches, loops, maps and `printf`. They follow a block that gives every
/// map its type, and there may also be an `END` or `interval` block.
pub fn script(fields: &'static Fields) -> impl Strategy<Value = String> {
    let block = (0..fields.probes.len()).prop_flat_map(move |i| {
        let probe = &fields.probes[i];
        // Predicates can't use variables, because a predicate runs before the
        // block sets any.
        let filter = prop_oneof![
            Just(String::new()),
            int_expr(probe)
                .prop_map(|e| format!("/{}/", e.replace("$x", "pid").replace("$y", "tid"))),
        ];
        (filter, prop::collection::vec(statement(probe), 0..4)).prop_map(move |(filter, body)| {
            format!(
                "{} {filter} {{ $x = 1; $y = 2; {} }}",
                probe.attach,
                body.join(" ")
            )
        })
    });
    let end = prop::sample::select(vec![
        "",
        "END { print(@m); clear(@m); }",
        "interval:s:1 { print(@s); exit(); }",
    ]);
    let prelude = format!(
        "{} {{ @v = 1; @m[1] = 1; @n[\"\", 1] = 1; @s[1] = sum(1); @t[1] = (1, comm); self->t = 1; }}",
        fields.prelude
    );
    (prop::collection::vec(block, 1..4), end)
        .prop_map(move |(blocks, end)| format!("{prelude}\n{}\n{end}", blocks.join("\n")))
}

// Generates integer expressions over the fields of `probe`, the builtins and
// the current task's struct, with an occasional integer at the edge of its
// type. Each map keeps one type, set by the first block of `script`.
fn int_expr(probe: &'static Probe) -> impl Strategy<Value = String> {
    let mut leaves = vec![
        "0",
        "1",
        "-1",
        "7",
        "4096",
        "0x7fffffffffffffff",
        "18446744073709551615",
        "pid",
        "tid",
        "nsecs",
        "cpu",
        "uid",
        "$x",
        "$y",
        "@v",
        "@m[pid]",
        "@n[comm, 1]",
        "self->t",
        "ppid",
        "curtask->tgid",
        "curtask->real_parent->pid",
        "curtask->comm[$x]",
        "curtask->comm[3]",
        "strlen(comm)",
        "strstr(comm, \"sh\")",
        "curtask->comm[strlen(comm) - 1]",
        "memcmp(comm, \"text\", 4)",
    ];
    leaves.extend(probe.ints);
    let leaf = prop::sample::select(leaves).prop_map(String::from);
    leaf.prop_recursive(3, 24, 3, move |int| {
        let op = prop::sample::select(vec![
            "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", "<=", ">", ">=",
            "&&", "||",
        ]);
        prop_oneof![
            (int.clone(), op, int.clone()).prop_map(|(a, op, b)| format!("({a} {op} {b})")),
            (prop::sample::select(vec!["-", "!", "~"]), int.clone())
                .prop_map(|(op, a)| format!("{op}({a})")),
            (int.clone(), int.clone(), int.clone())
                .prop_map(|(a, b, c)| format!("({a} ? {b} : {c})")),
            (
                str_expr(probe),
                prop::sample::select(vec!["==", "!="]),
                str_expr(probe)
            )
                .prop_map(|(a, op, b)| format!("({a} {op} {b})")),
            (
                prop::sample::select(vec!["strcontains", "strstr"]),
                str_expr(probe),
                str_expr(probe)
            )
                .prop_map(|(f, a, b)| format!("{f}({a}, {b})")),
            str_expr(probe).prop_map(|a| format!("strlen({a})")),
            int.prop_map(|a| format!("@m[{a}]")),
        ]
    })
}

fn str_expr(probe: &'static Probe) -> impl Strategy<Value = String> {
    let mut strings = vec![
        "comm",
        "\"text\"",
        "\"\"",
        "curtask->comm",
        "str_concat(comm, \"-\")",
        "str_concat(\"-\", curtask->comm)",
    ];
    strings.extend(probe.strings);
    prop::sample::select(strings).prop_map(String::from)
}

fn statement(probe: &'static Probe) -> impl Strategy<Value = String> {
    let int_expr = move || int_expr(probe);
    let str_expr = move || str_expr(probe);
    let simple = prop_oneof![
        int_expr().prop_map(|e| format!("@v = {e};")),
        (int_expr(), int_expr()).prop_map(|(k, v)| format!("@m[{k}] = {v};")),
        (str_expr(), int_expr()).prop_map(|(k, v)| format!("@n[{k}, 2] = {v};")),
        (int_expr(), str_expr()).prop_map(|(k, v)| format!("@c[{k}, {v}] = count();")),
        (int_expr(), int_expr()).prop_map(|(k, v)| format!("@s[{k}] = sum({v});")),
        int_expr().prop_map(|e| format!("@h = hist({e});")),
        int_expr().prop_map(|e| format!("@t[comm] = tseries({e}, 10ms, 5);")),
        int_expr().prop_map(|e| format!("@tm = tseries({e}, 1s, 60, \"min\");")),
        int_expr().prop_map(|e| format!("@l[comm] = lhist({e}, 0, 100, 10);")),
        int_expr().prop_map(|e| format!("@a = avg({e});")),
        int_expr().prop_map(|e| format!("@k[kstack] = max({e});")),
        int_expr().prop_map(|e| format!("@f[kstack(perf, 5), ksym({e})] = count();")),
        int_expr().prop_map(|e| format!("@u[str(uptr({e})), strerror({e})] = count();")),
        int_expr().prop_map(|e| format!("$x = {e};")),
        int_expr().prop_map(|e| format!("$y -= {e};")),
        int_expr().prop_map(|e| format!("self->t = {e};")),
        (int_expr(), str_expr())
            .prop_map(|(a, b)| format!("printf(\"%-5d %s %#x\\n\", {a}, {b}, {a});")),
        int_expr().prop_map(|e| format!("delete(@m[{e}]);")),
        Just("exit();".to_string()),
    ];
    simple.prop_recursive(3, 12, 4, move |inner| {
        let block = prop::collection::vec(inner, 0..3).prop_map(|s| s.join(" "));
        let branch = (int_expr(), block.clone(), block.clone())
            .prop_map(|(cond, then, other)| format!("if ({cond}) {{ {then} }} else {{ {other} }}"));
        prop_oneof![
            branch,
            for_loop(probe, block.clone()),
            map_loop(probe, block)
        ]
    })
}

// Generates a `for` loop around `block`. Loops with constant bounds and up to
// 100 passes are unrolled. Longer ones, and those with bounds that aren't
// constants, run as loops, through `bpf_loop` if the target has it. The body
// uses the counter and may leave early.
fn for_loop(
    probe: &'static Probe,
    block: impl Strategy<Value = String>,
) -> impl Strategy<Value = String> {
    let var = prop::sample::select(vec!["$i", "$j"]);
    let bound = prop_oneof![
        prop::sample::select(vec!["0", "1", "3", "40", "101", "20000"]).prop_map(String::from),
        int_expr(probe),
    ];
    let leave = prop_oneof![
        Just(String::new()),
        int_expr(probe).prop_map(|cond| format!("if ({cond}) {{ break; }}")),
        int_expr(probe).prop_map(|cond| format!("if ({cond}) {{ continue; }}")),
        int_expr(probe).prop_map(|cond| format!("if ({cond}) {{ return; }}")),
    ];
    let start = prop::sample::select(vec!["0", "2"]);
    (var, start, bound, leave, block, int_expr(probe)).prop_map(
        |(var, start, end, leave, body, value)| {
            format!("for {var} in {start}..{end} {{ {leave} @m[{var}] = {value}; {body} }}")
        },
    )
}

// Generates a loop through a map's entries around `block`. The body may delete
// the current entry and leave early. `block` may also change the map itself,
// which the checker refuses.
fn map_loop(
    probe: &'static Probe,
    block: impl Strategy<Value = String>,
) -> impl Strategy<Value = String> {
    let map = prop::sample::select(vec![
        ("$k", "@m", "delete(@m[$k]);"),
        ("$s, $k", "@n", "delete(@n[$s, $k]); printf(\"%s\", $s);"),
        ("$k", "@t", "$z = $v.1;"),
    ]);
    let leave = prop::sample::select(vec!["", "break;", "continue;", "return;", "exit();"]);
    (map, leave, block, int_expr(probe)).prop_map(|((keys, map, own), leave, body, cond)| {
        format!("for ({keys}, $v) in {map} {{ if ({cond}) {{ {own} {leave} }} {body} }}")
    })
}

/// The variables read by [`arithmetic`], and the cast applied when each is
/// set, so that they hold signed and unsigned values of several widths.
pub const ARITHMETIC_VARS: [(&str, &str); 4] = [
    ("$a", "(s64)"),
    ("$b", "(u64)"),
    ("$c", "(s32)"),
    ("$d", "(u16)"),
];

/// Generates integer expressions over [`ARITHMETIC_VARS`] and constants,
/// including constants at the edges of their types, with every operator and
/// cast. They are used to compare the kernel's arithmetic with that of
/// `types::evaluate` in userspace.
pub fn arithmetic() -> impl Strategy<Value = String> {
    let leaf = prop::sample::select(vec![
        "$a",
        "$b",
        "$c",
        "$d",
        "0",
        "1",
        "-1",
        "2",
        "7",
        "31",
        "32",
        "63",
        "64",
        "65",
        "255",
        "0x7fffffffffffffff",
        "18446744073709551615",
        "(-0x7fffffffffffffff - 1)",
    ])
    .prop_map(String::from);
    leaf.prop_recursive(4, 32, 3, |int| {
        let binary = prop::sample::select(vec![
            "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", "<=", ">", ">=",
            "&&", "||",
        ]);
        let unary = prop::sample::select(vec![
            "-", "!", "~", "(u8)", "(u16)", "(u32)", "(u64)", "(s8)", "(s16)", "(s32)", "(s64)",
            "bswap",
        ]);
        // `bswap()` with each width that a cast can give it.
        let swap = prop::sample::select(vec!["(u16)", "(s16)", "(u32)", "(s32)", "(u8)"]);
        prop_oneof![
            3 => (int.clone(), binary, int.clone()).prop_map(|(a, op, b)| format!("({a} {op} {b})")),
            2 => (unary, int.clone()).prop_map(|(op, a)| format!("{op}({a})")),
            1 => (swap, int.clone()).prop_map(|(cast, a)| format!("bswap({cast}({a}))")),
            1 => (int.clone(), int.clone(), int)
                .prop_map(|(a, b, c)| format!("({a} ? {b} : {c})")),
        ]
    })
}

/// Generates values for [`ARITHMETIC_VARS`], from the edges of each width or
/// at random.
pub fn arithmetic_input() -> impl Strategy<Value = u64> {
    prop_oneof![
        prop::sample::select(vec![
            0,
            1,
            2,
            63,
            64,
            0x7f,
            0x80,
            0xff,
            0x7fff,
            0x8000,
            0xffff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            u64::MAX,
            u64::MAX - 1,
        ]),
        any::<u64>(),
    ]
}
