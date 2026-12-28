//! Proptest strategies for whole scripts, for the codegen property tests
//! and for the root test that loads generated scripts into a real kernel.
//!
//! The scripts use one set of tracepoints and fields, given as [`Fields`]:
//! [`FAKE`] for `EveryTracepoint`, or [`OPENAT`] for a real kernel.

use proptest::prelude::*;

/// The tracepoints a generated script attaches to, and the fields it reads.
pub struct Fields {
    /// The probes a block can attach to.
    pub probes: &'static [&'static str],
    /// The probe of the block that gives every map its type.
    pub prelude: &'static str,
    /// Four integer fields, as `args.NAME`.
    pub ints: [&'static str; 4],
    /// A field holding a pointer to a string, as `args.NAME`.
    pub path: &'static str,
}

/// `EveryTracepoint`'s tracepoints, with integers of several widths and
/// signs.
pub const FAKE: Fields = Fields {
    probes: &[
        "tracepoint:a:b",
        "tracepoint:a:*",
        "tracepoint:a:b, tracepoint:other:b",
    ],
    prelude: "tracepoint:a:c",
    ints: ["args.a", "args.b", "args.c", "args.big"],
    path: "args.path",
};

/// `openat` on a real kernel, on x86_64 and arm64 alike.
pub const OPENAT: Fields = Fields {
    probes: &["tracepoint:syscalls:sys_enter_openat"],
    prelude: "tracepoint:syscalls:sys_enter_close",
    ints: ["args.dfd", "args.flags", "args.mode", "args.__syscall_nr"],
    path: "args.filename",
};

/// A script of one to three blocks on `fields`' probes, with branches,
/// loops, maps and `printf`, after a block that gives every map its type,
/// and perhaps an `END` or `interval` block.
pub fn script(fields: &'static Fields) -> impl Strategy<Value = String> {
    let probe = prop::sample::select(fields.probes);
    // A filter runs before the block sets any variable.
    let filter = prop_oneof![
        Just(String::new()),
        int_expr(fields).prop_map(|e| format!("/{}/", e.replace("$x", "pid").replace("$y", "tid"))),
    ];
    let block = (
        probe,
        filter,
        prop::collection::vec(statement(fields), 0..4),
    )
        .prop_map(|(probe, filter, body)| {
            format!("{probe} {filter} {{ $x = 1; $y = 2; {} }}", body.join(" "))
        });
    let end = prop::sample::select(vec![
        "",
        "END { print(@m); clear(@m); }",
        "interval:s:1 { print(@s); exit(); }",
    ]);
    let prelude = format!(
        "{} {{ @v = 1; @m[1] = 1; @n[\"\", 1] = 1; @s[1] = sum(1); self->t = 1; }}",
        fields.prelude
    );
    (prop::collection::vec(block, 1..4), end)
        .prop_map(move |(blocks, end)| format!("{prelude}\n{}\n{end}", blocks.join("\n")))
}

// Integer expressions over `fields` and the builtins, with the odd integer
// at the edge of its type. Each map keeps one type, as `script`'s first
// block sets it.
fn int_expr(fields: &'static Fields) -> impl Strategy<Value = String> {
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
    ];
    leaves.extend(fields.ints);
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
                str_expr(fields),
                prop::sample::select(vec!["==", "!="]),
                str_expr(fields)
            )
                .prop_map(|(a, op, b)| format!("({a} {op} {b})")),
            int.prop_map(|a| format!("@m[{a}]")),
        ]
    })
}

fn str_expr(fields: &'static Fields) -> impl Strategy<Value = String> {
    let read = format!("str({})", fields.path);
    prop::sample::select(vec![
        "comm".to_string(),
        "\"text\"".into(),
        "\"\"".into(),
        read,
    ])
}

fn statement(fields: &'static Fields) -> impl Strategy<Value = String> {
    let int_expr = move || int_expr(fields);
    let str_expr = move || str_expr(fields);
    let simple = prop_oneof![
        int_expr().prop_map(|e| format!("@v = {e};")),
        (int_expr(), int_expr()).prop_map(|(k, v)| format!("@m[{k}] = {v};")),
        (str_expr(), int_expr()).prop_map(|(k, v)| format!("@n[{k}, 2] = {v};")),
        (int_expr(), str_expr()).prop_map(|(k, v)| format!("@c[{k}, {v}] = count();")),
        (int_expr(), int_expr()).prop_map(|(k, v)| format!("@s[{k}] = sum({v});")),
        int_expr().prop_map(|e| format!("@h = hist({e});")),
        int_expr().prop_map(|e| format!("@l[comm] = lhist({e}, 0, 100, 10);")),
        int_expr().prop_map(|e| format!("@a = avg({e});")),
        int_expr().prop_map(|e| format!("@k[kstack] = max({e});")),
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
        prop_oneof![branch, for_loop(fields, block)]
    })
}

// A `for` loop around `block`. Constant bounds of up to 100 passes are
// unrolled; longer ones, and bounds that aren't constants, run as loops,
// through `bpf_loop` on a target that has it. The body may leave early, and
// uses its counter.
fn for_loop(
    fields: &'static Fields,
    block: impl Strategy<Value = String>,
) -> impl Strategy<Value = String> {
    let var = prop::sample::select(vec!["$i", "$j"]);
    let bound = prop_oneof![
        prop::sample::select(vec!["0", "1", "3", "40", "101", "20000"]).prop_map(String::from),
        int_expr(fields),
    ];
    let leave = prop_oneof![
        Just(String::new()),
        int_expr(fields).prop_map(|cond| format!("if ({cond}) {{ break; }}")),
    ];
    let start = prop::sample::select(vec!["0", "2"]);
    (var, start, bound, leave, block, int_expr(fields)).prop_map(
        |(var, start, end, leave, body, value)| {
            format!("for {var} in {start}..{end} {{ {leave} @m[{var}] = {value}; {body} }}")
        },
    )
}
