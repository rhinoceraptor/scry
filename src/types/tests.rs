use std::cell::RefCell;

use super::*;
use crate::syntax::parser::parse;
use crate::types::target::BpfFunction;

// A target with a fixed set of tracepoints, which records each lookup.
struct FakeTarget {
    tracepoints: Vec<(&'static str, &'static str)>,
    unknown: bool,
    bpf_loop: bool,
    lookups: RefCell<Vec<String>>,
    btf: &'static crate::btf::Btf,
    modules: Vec<(&'static str, &'static crate::btf::Btf)>,
}

// Two kernel modules. Each has a struct of its own, and a function that takes
// a pointer to it. Both structs have the same type ID, because the types of
// every module continue those of the kernel.
fn fake_modules(base: &'static crate::btf::Btf) -> Vec<(&'static str, &'static crate::btf::Btf)> {
    let int = 1;
    let file_ptr = base.pointer_to_struct("file").unwrap();
    let mut b = crate::btf::builder::Builder::split(base);
    let conn = b.composite(
        "nf_conn",
        16,
        false,
        &[("status", int, 0, 0), ("file", file_ptr, 64, 0)],
    );
    let conn_ptr = b.ptr(conn);
    b.function("nf_conn_in", &[("ct", conn_ptr), ("dir", int)], int);
    let nf = crate::btf::Btf::parse_split(&b.build(), base).unwrap();
    let mut b = crate::btf::builder::Builder::split(base);
    let other = b.composite(
        "other_thing",
        16,
        false,
        &[("pad", int, 0, 0), ("count", int, 96, 0)],
    );
    let other_ptr = b.ptr(other);
    b.function("other_conn_in", &[("ct", other_ptr), ("dir", int)], int);
    let other = crate::btf::Btf::parse_split(&b.build(), base).unwrap();
    vec![
        ("nf_fake", &*Box::leak(Box::new(nf))),
        ("other_mod", &*Box::leak(Box::new(other))),
    ]
}

impl FakeTarget {
    fn new() -> FakeTarget {
        FakeTarget {
            tracepoints: vec![
                ("raw_syscalls", "sys_enter"),
                ("sched", "sched_switch"),
                ("syscalls", "sys_enter_openat"),
                ("sched", "sched_process_exec"),
                ("sched", "sched_wakeup"),
                ("syscalls", "sys_enter_execve"),
                ("sock", "inet_sock_set_state"),
            ],
            unknown: false,
            bpf_loop: false,
            lookups: RefCell::new(Vec::new()),
            btf: crate::types::target::fake_btf(),
            modules: Vec::new(),
        }
    }
}

// Shortened versions of the format files in Linux 6.12.
fn fake_format(name: &str) -> &'static str {
    match name {
        "sys_enter" => {
            "\tfield:long id;\toffset:8;\tsize:8;\tsigned:1;
\tfield:unsigned long args[6];\toffset:16;\tsize:48;\tsigned:0;"
        }
        "sched_switch" => {
            "\tfield:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t prev_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:char next_comm[16];\toffset:40;\tsize:16;\tsigned:0;
\tfield:pid_t next_pid;\toffset:56;\tsize:4;\tsigned:1;"
        }
        "sys_enter_execve" => {
            "\tfield:const char * filename;\toffset:16;\tsize:8;\tsigned:0;
\tfield:const char *const * argv;\toffset:24;\tsize:8;\tsigned:0;"
        }
        "sys_enter_openat" => {
            "\tfield:int dfd;\toffset:16;\tsize:8;\tsigned:0;
\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;"
        }
        "sched_process_exec" => {
            "\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;"
        }
        "inet_sock_set_state" => {
            "\tfield:const void * skaddr;\toffset:8;\tsize:8;\tsigned:0;
\tfield:int oldstate;\toffset:16;\tsize:4;\tsigned:1;
\tfield:__u16 sport;\toffset:24;\tsize:2;\tsigned:0;
\tfield:__u8 saddr[4];\toffset:32;\tsize:4;\tsigned:0;
\tfield:__u8 daddr[4];\toffset:36;\tsize:4;\tsigned:0;
\tfield:__u8 saddr_v6[16];\toffset:40;\tsize:16;\tsigned:0;
\tfield:__u8 daddr_v6[16];\toffset:56;\tsize:16;\tsigned:0;"
        }
        "sched_wakeup" => {
            "\tfield:char comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t pid;\toffset:24;\tsize:4;\tsigned:1;"
        }
        _ => "",
    }
}

impl Target for FakeTarget {
    fn has_bpf_loop(&self) -> bool {
        self.bpf_loop
    }

    fn bpf_functions(&self) -> Result<Vec<BpfFunction>, String> {
        if self.unknown {
            return Err("only root can list them".to_string());
        }
        let function = |program, type_id, name: &str| BpfFunction {
            program,
            type_id,
            name: name.to_string(),
        };
        Ok(vec![
            function(7, 3, "xdp_filter"),
            function(7, 5, "parse_header"),
            function(9, 3, "xdp_filter"),
        ])
    }

    fn tracepoint(&self, category: &str, name: &str) -> Lookup {
        self.lookups.borrow_mut().push(format!("{category}:{name}"));
        if self.unknown {
            Lookup::Unknown("permission denied".to_string())
        } else if self.tracepoints.contains(&(category, name)) {
            Lookup::Found(fake_format(name).to_string())
        } else {
            Lookup::Missing
        }
    }

    fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
        if self.unknown {
            return Err("permission denied".to_string());
        }
        let mut list: Vec<_> = self
            .tracepoints
            .iter()
            .map(|(c, n)| (c.to_string(), n.to_string()))
            .collect();
        list.sort();
        Ok(list)
    }

    fn btf(&self) -> Result<&crate::btf::Btf, String> {
        if self.unknown {
            return Err("permission denied".to_string());
        }
        Ok(self.btf)
    }

    fn kernel_functions(&self) -> Result<Vec<String>, String> {
        let mut names: Vec<String> = self.btf()?.function_names().map(str::to_string).collect();
        for (_, btf) in &self.modules {
            names.extend(btf.function_names().map(str::to_string));
        }
        names.sort();
        Ok(names)
    }

    fn function_module(&self, function: &str) -> Option<String> {
        self.modules
            .iter()
            .find(|(_, btf)| btf.function(function).is_some())
            .map(|(name, _)| name.to_string())
    }

    fn kernel_function_size(&self, _: Option<&str>, name: &str) -> Result<u64, String> {
        match name {
            "vfs_read" => Ok(0x200),
            _ => Err("the kernel hides its symbols' addresses".to_string()),
        }
    }

    // Instructions start at multiples of 4, whatever the architecture.
    fn check_instruction(
        &self,
        _: &std::path::Path,
        _: &crate::symbols::SymbolTable,
        address: u64,
    ) -> Result<(), String> {
        if address.is_multiple_of(4) {
            Ok(())
        } else {
            Err(format!("{address:#x} is in the middle of an instruction"))
        }
    }

    fn functions_in(&self, module: &str) -> Result<Vec<String>, String> {
        let btf = match module {
            "vmlinux" => self.btf,
            _ => match self.module_btf(module) {
                Ok(btf) => btf,
                Err(_) => return Ok(Vec::new()),
            },
        };
        let mut names: Vec<String> = btf.function_names().map(str::to_string).collect();
        names.sort();
        Ok(names)
    }

    fn module_btf(&self, module: &str) -> Result<&crate::btf::Btf, String> {
        self.modules
            .iter()
            .find(|(name, _)| *name == module)
            .map(|(_, btf)| *btf)
            .ok_or_else(|| format!("no BTF for module `{module}`"))
    }

    fn kernel_address(&self, symbol: &str) -> Result<u64, String> {
        match symbol {
            "init_task" => Ok(0xffff_ffff_8240_0000),
            _ => Err(format!("the kernel has no symbol `{symbol}`")),
        }
    }

    fn user_address(
        &self,
        binary: &std::path::Path,
        symbol: &str,
        process: Option<u32>,
    ) -> Result<u64, String> {
        match (binary.to_str().unwrap(), symbol, process) {
            ("/bin/fake", "version", _) => Ok(0x404010),
            ("/bin/other", "version", Some(42)) => Ok(0x5555_0000_4010),
            ("/bin/other", "version", _) => Err("it needs a process".to_string()),
            _ => Err(format!("it has no `{symbol}`")),
        }
    }

    fn cgroup_id(&self, path: &str) -> Result<u64, String> {
        match path {
            "/system.slice" => Ok(4242),
            _ => Err(format!("{path} doesn't exist")),
        }
    }

    fn user_binaries(&self, pattern: &str) -> Result<Vec<std::path::PathBuf>, String> {
        let found: Vec<std::path::PathBuf> = ["/bin/fake", "/bin/other"]
            .into_iter()
            .filter(|path| super::pattern::glob(pattern, path))
            .map(Into::into)
            .collect();
        if found.is_empty() {
            return Err(format!("no program or library matches `{pattern}`"));
        }
        Ok(found)
    }

    fn user_functions(
        &self,
        name: &str,
    ) -> Result<(std::path::PathBuf, crate::symbols::SymbolTable), String> {
        match name {
            "/bin/fake" | "fake" => Ok((
                "/bin/fake".into(),
                crate::symbols::SymbolTable::fake(&[
                    ("main", 0x401000),
                    ("readline", 0x402000),
                    ("read_history", 0x403000),
                    ("elsewhere", 0x900000),
                ]),
            )),
            "/bin/other" => Ok((
                "/bin/other".into(),
                crate::symbols::SymbolTable::fake(&[("main", 0x401000), ("readline", 0x402000)]),
            )),
            _ => Err(format!("can't open {name}: No such file or directory")),
        }
    }
}

fn check_with(text: &str, target: &FakeTarget) -> Result<Checked, Diagnostic> {
    let source = Source::new("-e", text).unwrap();
    let script = parse(&source).unwrap_or_else(|d| panic!("{}", d.render(&source)));
    check(&source, &script, target)
}

fn check_ok(text: &str) -> TypedScript {
    let source = Source::new("-e", text).unwrap();
    match check_with(text, &FakeTarget::new()) {
        Ok(checked) => {
            assert!(checked.warnings.is_empty(), "{:?}", checked.warnings);
            checked.script
        }
        Err(d) => panic!("{}", d.render(&source)),
    }
}

fn check_err(text: &str) -> Diagnostic {
    check_with(text, &FakeTarget::new()).expect_err("checking should have failed")
}

const SYS_ENTER: &str = "tracepoint:raw_syscalls:sys_enter";

// Returns the first key of the first update in the first block.
fn first_key(script: &TypedScript) -> &TypedExpr {
    match &script.blocks[0].stmts[0] {
        TypedStmt::Update { keys, value, .. } => keys.first().or(value.as_ref()).unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn types_kernel_function_arguments() {
    let script = check_ok("kprobe:vfs_read { @[args.count] = count(); }");
    assert_eq!(
        script.blocks[0].attach,
        [AttachPoint::Function {
            function: "vfs_read".to_string(),
            into: 0,
            probe: FunctionProbe::Kprobe,
            module: None,
            named_module: None,
            span: Span::new(0, 15)
        }]
    );
    let key = first_key(&script);
    assert_eq!(
        key.kind,
        TypedExprKind::Arg {
            offset: crate::arch::arg_offset(2).unwrap(),
            size: 8
        }
    );
    assert_eq!(key.ty, Type::U64);
    // Pointers are addresses, and `str()` reads kernel memory.
    let script = check_ok("kprobe:vfs_read { @[args.file, str(args.buf)] = count(); }");
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    assert_eq!(keys[0].ty, Type::U64);
    assert!(matches!(
        keys[1].kind,
        TypedExprKind::ReadStr { user: false, .. }
    ));
    // Parameters without names are numbered.
    check_ok("kprobe:unnamed { @[args.arg0] = count(); }");
}

#[test]
fn types_return_values() {
    let script = check_ok("kretprobe:vfs_read { @ = sum(retval); }");
    assert_eq!(script.blocks[0].attach[0].name(), "kretprobe:vfs_read");
    let value = first_key(&script);
    assert_eq!(
        value.kind,
        TypedExprKind::Arg {
            offset: crate::arch::RETVAL_OFFSET,
            size: 8
        }
    );
    assert_eq!(value.ty, Type::I64);
    let bool = check_ok("kretprobe:by_value { @[retval] = count(); }");
    assert_eq!(
        first_key(&bool).kind,
        TypedExprKind::Arg {
            offset: crate::arch::RETVAL_OFFSET,
            size: 1
        }
    );
}

#[test]
fn explains_what_kernel_probes_cant_see() {
    for (text, code, message) in [
        (
            "kretprobe:vfs_read { @[args.count] = count(); }",
            Code::ProbeUnverified,
            "can't read the arguments of kretprobe `vfs_read`: a kretprobe can't see the arguments",
        ),
        (
            "kprobe:vfs_read { @[retval] = count(); }",
            Code::Unsupported,
            "kprobe `vfs_read` has no `retval`: only kretprobe, fexit and uretprobe blocks have `retval`",
        ),
        (
            "kretprobe:do_exit { @[retval] = count(); }",
            Code::Unsupported,
            "kretprobe `do_exit` has no `retval`: `do_exit` returns nothing",
        ),
        (
            "kprobe:vfs_read { @[args.nope] = count(); }",
            Code::UnknownName,
            "kprobe `vfs_read` has no argument `nope`",
        ),
        (
            "kprobe:many_args { @[args.i] = count(); }",
            Code::Unsupported,
            "`args.i` is `int`, and arguments passed on the stack aren't supported yet",
        ),
        (
            "kprobe:by_value { @[args.ts] = count(); }",
            Code::Unsupported,
            "`args.ts` is `struct timespec64`, and structs passed by value aren't supported yet",
        ),
        (
            "kprobe:nope { }",
            Code::ProbeNotFound,
            "kernel function `nope` doesn't exist on this host",
        ),
        (
            "kprobe:nope* { }",
            Code::ProbeNotFound,
            "no kernel function on this host matches `kprobe:nope*`",
        ),
        (
            "kprobe:vfs_read, tracepoint:sched:sched_switch { @[args.prev_pid] = count(); }",
            Code::UnknownName,
            "kprobe `vfs_read` has no argument `prev_pid`",
        ),
        (
            "kprobe:a:b:c:d { }",
            Code::InvalidProbe,
            "`kprobe:a:b:c:d` isn't a valid kprobe",
        ),
        (
            "BEGIN { printf(\"%d\\n\", retval); }",
            Code::Unsupported,
            "`retval` describes the traced event",
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
        assert!(err.message.starts_with(message), "{text}: {}", err.message);
    }
}

// Returns a load of `size` bytes at `ptr + offset`.
fn load(ptr: TypedExprKind, offset: u32, size: u32) -> TypedExprKind {
    TypedExprKind::Load {
        ptr: Box::new(TypedExpr {
            kind: ptr,
            ty: Type::U64,
            span: Span::new(0, 0),
        }),
        offset,
        size,
        user: false,
    }
}

// Formats an expression without its spans, so that two can be compared.
fn shape(kind: &TypedExprKind) -> String {
    let text = format!("{kind:?}");
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find("span: Span") {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        rest = &rest[rest.find('}').unwrap() + 1..];
    }
    out + rest
}

#[test]
fn reads_members_of_kernel_structs() {
    let file = TypedExprKind::Arg {
        offset: crate::arch::arg_offset(0).unwrap(),
        size: 8,
    };
    let key = |text: &str| {
        let script = check_ok(&format!("kprobe:vfs_read {{ @[{text}] = count(); }}"));
        let key = first_key(&script);
        (shape(&key.kind), key.ty)
    };
    // This goes through two pointers: to the inode, and then to its number.
    let ino = (shape(&load(load(file.clone(), 24, 8), 64, 8)), Type::U64);
    assert_eq!(key("args.file->f_inode->i_ino"), ino);
    // `.` follows pointers too.
    assert_eq!(key("args.file.f_inode.i_ino"), ino);
    // An embedded struct adds its offset. f_path is at 8 and dentry is at 8
    // inside it. d_name is at 32, and len is at 4 inside its anonymous union.
    let dentry = load(file.clone(), 16, 8);
    assert_eq!(
        key("args.file->f_path.dentry->d_name.len"),
        (shape(&load(dentry.clone(), 36, 4)), Type::U64)
    );
    assert_eq!(key("args.file->f_inode->i_mode").1, Type::U64);
    assert_eq!(key("args.file->f_flags").1, Type::I64);
    // A char array is a string, read from the kernel.
    let script = check_ok("kprobe:vfs_read { @[args.file->f_path.dentry->d_iname] = count(); }");
    let iname = first_key(&script);
    assert_eq!(iname.ty, Type::Str { len: 32 });
    let TypedExprKind::ReadStr { ptr, user: false } = &iname.kind else {
        panic!("{iname:?}")
    };
    assert!(matches!(
        &ptr.kind,
        TypedExprKind::Binary {
            op: BinaryOp::Add,
            ..
        }
    ));
    // str() of a pointer member.
    let script =
        check_ok("kprobe:vfs_read { @[str(args.file->f_path.dentry->d_name.name)] = count(); }");
    let name = first_key(&script);
    assert_eq!(
        name.ty,
        Type::Str {
            len: DEFAULT_STR_LEN
        }
    );
    let TypedExprKind::ReadStr { ptr, user: false } = &name.kind else {
        panic!("{name:?}")
    };
    assert_eq!(shape(&ptr.kind), shape(&load(dentry, 40, 8)));
    // `str()` also works on the return value.
    check_ok(
        "kretprobe:get_file { @[retval->f_flags, str(retval->f_path.dentry->d_name.name)] = count(); }",
    );
}

#[test]
fn types_trampoline_arguments_and_return_values() {
    let context = TypedExprKind::Context;
    let key = |text: &str| {
        let script = check_ok(text);
        let key = first_key(&script);
        (shape(&key.kind), key.ty)
    };
    // This is
    // `vfs_read(struct file *file, char *buf, size_t count, loff_t *pos)`.
    // Each argument has a slot, and the return value follows them.
    assert_eq!(
        key("fentry:vfs_read { @[args.count] = count(); }"),
        (shape(&load(context.clone(), 16, 8)), Type::U64)
    );
    assert_eq!(
        key("fexit:vfs_read { @[retval] = count(); }"),
        (shape(&load(context.clone(), 32, 8)), Type::I64)
    );
    assert_eq!(
        key("fexit:vfs_read { @[args.file->f_inode->i_ino] = count(); }"),
        (
            shape(&load(load(load(context, 0, 8), 24, 8), 64, 8)),
            Type::U64
        )
    );
    let err = check_err("fentry:vfs_read { @[retval] = count(); }");
    assert!(
        err.message
            .contains("only kretprobe, fexit and uretprobe blocks"),
        "{}",
        err.message
    );
    let err = check_err("kretprobe:vfs_read { @[args.count] = count(); }");
    assert!(err.message.contains("fexit can"), "{}", err.message);
}

#[test]
fn checks_each_trampoline_against_its_own_function() {
    // retval is ssize_t in one and a pointer in the other.
    let text = "fexit:vfs_read, fexit:get_file { @[retval] = count(); exit(); @x = count(); }";
    let source = Source::new("-e", text).unwrap();
    let script = parse(&source).unwrap();
    let checked = check(&source, &script, &FakeTarget::new()).unwrap();
    assert_eq!(checked.script.blocks.len(), 2);
    assert_eq!(checked.script.maps[0].key, [Type::I64]);
    // The unreachable statement is reported once, not once per probe.
    assert_eq!(checked.warnings.len(), 1, "{:?}", checked.warnings);
}

#[test]
fn gives_each_trampoline_its_own_program() {
    let script = check_ok("fentry:vfs_* { @[comm] = count(); }");
    assert!(script.blocks.len() > 1);
    assert!(script.blocks.iter().all(|b| b.attach.len() == 1));
    let script = check_ok("kprobe:vfs_* { @[comm] = count(); }");
    assert_eq!(script.blocks.len(), 1);
}

#[test]
fn types_user_function_arguments() {
    let script = check_ok("uprobe:fake:readline { @[args.arg1, str(args.arg0)] = count(); }");
    assert_eq!(
        script.blocks[0].attach,
        [AttachPoint::User {
            binary: "/bin/fake".to_string(),
            symbol: "readline".to_string(),
            into: 0,
            address: None,
            offset: 0x2000,
            ret: false,
            span: Span::new(0, 20),
        }]
    );
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    assert_eq!(
        keys[0].kind,
        TypedExprKind::Arg {
            offset: crate::arch::arg_offset(1).unwrap(),
            size: 8
        }
    );
    assert_eq!(keys[0].ty, Type::U64);
    assert!(matches!(
        keys[1].kind,
        TypedExprKind::ReadStr { user: true, .. }
    ));
    // A wildcard attaches to each function that matches.
    let script = check_ok("uretprobe:/bin/fake:read* { @[probe, retval] = count(); }");
    let names: Vec<String> = script.blocks.iter().map(|b| b.attach[0].name()).collect();
    assert_eq!(
        names,
        [
            "uretprobe:/bin/fake:readline",
            "uretprobe:/bin/fake:read_history"
        ]
    );
    let script = check_ok("uretprobe:fake:readline { @[str(retval)] = count(); }");
    assert!(matches!(
        first_key(&script).kind,
        TypedExprKind::ReadStr { user: true, .. }
    ));
}

#[test]
fn checks_a_block_once_per_kind_of_probe() {
    let script = check_ok(
        "tracepoint:sched:sched_switch, kprobe:vfs_read, tracepoint:sched:sched_wakeup, kretprobe:vfs_read { @[comm] = count(); }",
    );
    let kinds: Vec<Vec<String>> = script
        .blocks
        .iter()
        .map(|b| b.attach.iter().map(|a| a.name()).collect())
        .collect();
    assert_eq!(
        kinds,
        [
            vec![
                "tracepoint:sched:sched_switch",
                "tracepoint:sched:sched_wakeup"
            ],
            vec!["kprobe:vfs_read"],
            vec!["kretprobe:vfs_read"],
        ]
    );
}

#[test]
fn checks_probe_groups_and_filters_where_they_are_used() {
    // If only some of a group's probes have the fields used by a filter, that
    // is an error at the place where the filter is used, and the error names
    // the probe.
    let err = check_err(
        "probeset opens = tracepoint:syscalls:sys_enter_openat, kprobe:vfs_read\nfilter cwd = args.dfd < 0\nopens /cwd/ { @ = count(); }",
    );
    assert_eq!(err.message, "kprobe `vfs_read` has no argument `dfd`");
    // The filter works for probes that have the field.
    let script = check_ok(
        "probeset opens = tracepoint:syscalls:sys_enter_openat, kprobe:vfs_read\nfilter cwd = args.dfd < 0\ntracepoint:syscalls:sys_enter_openat /cwd/ { @a = count(); }\nopens /pid != 1/ { @b = count(); }",
    );
    assert_eq!(script.blocks.len(), 3);
    // Groups can be used on both sides of a pair.
    let script = check_with(
        "probeset s = kprobe:vfs_read, tracepoint:syscalls:sys_enter_openat\nprobeset e = kretprobe:vfs_read, tracepoint:sched:sched_switch\npair x[tid] = s -> e\nx:end { @ = hist(x.ns); }",
        &FakeTarget::new(),
    )
    .unwrap()
    .script;
    assert_eq!(
        (&script.pairs[0].start, &script.pairs[0].end),
        (
            &vec![
                "kprobe:vfs_read".to_string(),
                "tracepoint:syscalls:sys_enter_openat".to_string()
            ],
            &vec![
                "kretprobe:vfs_read".to_string(),
                "tracepoint:sched:sched_switch".to_string()
            ]
        )
    );
}

#[test]
fn expands_wildcards_in_user_files() {
    let names = |text: &str| -> Vec<String> {
        let script = check_ok(text);
        script
            .blocks
            .iter()
            .flat_map(|b| b.attach.iter().map(|a| a.name()))
            .collect()
    };
    assert_eq!(
        names("uprobe:/bin/*:readline { @ = count(); }"),
        ["uprobe:/bin/fake:readline", "uprobe:/bin/other:readline"]
    );
    // Files without the function are skipped, as long as one file has it.
    assert_eq!(
        names("uprobe:/bin/*:read_history { @ = count(); }"),
        ["uprobe:/bin/fake:read_history"]
    );
    let err = check_err("uprobe:/bin/*:write { @ = count(); }");
    assert_eq!(err.code, Code::ProbeNotFound);
    assert_eq!(
        err.message,
        "none of the 2 files matching `/bin/*` has a function matching `write`"
    );
    let err = check_err("uprobe:/bin/oth?r:write { @ = count(); }");
    assert_eq!(err.message, "/bin/other has no function matching `write`");
    let err = check_err("uprobe:/sbin/*:write { @ = count(); }");
    assert_eq!(
        err.message,
        "can't use `/sbin/*` for uprobe `uprobe:/sbin/*:write`: no program or library matches `/sbin/*`"
    );
    // This also works for USDT probes. There is one semaphore warning, which
    // says how many files it is about.
    let checked = check_with(
        "usdt:/bin/*:app:guarded { @ = count(); }",
        &FakeTarget::new(),
    )
    .unwrap();
    assert_eq!(checked.script.blocks.len(), 2);
    assert!(
        checked
            .warnings
            .iter()
            .any(|w| w.code == Code::UsdtSemaphore && w.message.contains("in 2 files")),
        "{:?}",
        checked.warnings
    );
}

#[test]
fn warns_about_busy_probes() {
    let warned = |text: &str| {
        let script = check_ok(text);
        busy_probe_warnings(&script)
            .into_iter()
            .map(|w| w.message)
            .collect::<Vec<_>>()
    };
    let found = warned("tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("`tracepoint:raw_syscalls:sys_enter` can fire"),
        "{found:?}"
    );
    assert!(warned("tracepoint:raw_syscalls:sys_enter /pid == 1/ { @ = count(); }").is_empty());
    assert!(warned("kprobe:vfs_read { @ = count(); }").is_empty());
    // The start of a pair is checked, but not its end, which can't have a
    // predicate.
    assert_eq!(
        warned("pair x[tid] = tracepoint:raw_syscalls:sys_enter -> tracepoint:sched:sched_switch")
            .len(),
        1
    );
    assert!(warned("pair x[tid] = tracepoint:raw_syscalls:sys_enter /pid == 1/ -> tracepoint:sched:sched_switch").is_empty());
}

#[test]
fn checks_pair_probes() {
    let err = check_err("pair x[tid] = kprobe:vfs_read -> kprobe:vfs_read x:end { @ = count(); }");
    assert_eq!(err.code, Code::InvalidPair);
    assert!(
        err.message.contains("starts and ends at `kprobe:vfs_read`"),
        "{}",
        err.message
    );
    // An overlap between wildcards is found after they are expanded.
    let err = check_err("pair x[tid] = kprobe:vfs_* -> kprobe:vfs_write");
    assert!(
        err.message.contains("`kprobe:vfs_write`"),
        "{}",
        err.message
    );

    let warnings = |text: &str| check_with(text, &FakeTarget::new()).unwrap().warnings;
    let found = warnings("pair x[tid] = kprobe:vfs_* -> kretprobe:vfs_* x:end { @ = count(); }");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].code, Code::AmbiguousPair);
    // With the function's name in the key, each start is matched with the
    // return of the same function.
    check_ok(
        "pair x[tid, func] = kprobe:vfs_* -> kretprobe:vfs_* x:end { @[probe] = hist(x.ns); }",
    );

    let found = warnings(
        "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read
             x:end /pid == 1/ { exit(); } x:end { exit(); } x:end { @ = count(); }",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].code, Code::UnreachableCode);
    assert!(
        found[0].message.contains("earlier `x:end`"),
        "{}",
        found[0].message
    );

    let err =
        check_err("pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read y:end { @ = count(); }");
    assert_eq!(err.code, Code::UnknownName);
    assert_eq!(err.message, "there is no pair called `y`");
    assert_eq!(err.notes, ["the pairs are `x`"]);
    // `kprobe:end` is still a kprobe.
    assert_ne!(
        check_err("kprobe:end { @ = count(); }").code,
        Code::UnknownName
    );
}

#[test]
fn keeps_strings_in_pairs() {
    let script = check_ok(
        "pair x[tid] = kprobe:vfs_read with { name = comm } -> kretprobe:vfs_read
             x:end { @[x.name] = count(); }",
    );
    assert_eq!(script.pairs[0].capture_types, [Type::Str { len: 16 }]);
    assert_eq!(script.maps[0].key, [Type::Str { len: 16 }]);
    let script = check_ok(
        "pair x[tid] = kprobe:vfs_read with { s = kstack } -> kretprobe:vfs_read
        x:end { @[x.s] = hist(x.ns); }",
    );
    assert_eq!(script.maps[0].key, [Type::KSTACK]);
}

#[test]
fn follows_kept_pointers() {
    let script = check_ok(
        "pair x[tid] = kprobe:vfs_read with { f = args.file, n = args.count } -> kretprobe:vfs_read
             x:end { @[str(x.f->f_path.dentry->d_name.name)] = sum(x.n); }",
    );
    assert_eq!(script.maps[0].key, [Type::Str { len: 64 }]);
    let err = check_err(
        "pair x[tid] = kprobe:vfs_read with { n = args.count } -> kretprobe:vfs_read
             x:end { @ = sum(x.n->f_pos); }",
    );
    assert!(
        err.message.starts_with("`x.n` has no kernel type"),
        "{}",
        err.message
    );
}

#[test]
fn reads_open_pair_starts() {
    let script = check_ok(&format!(
        "pair read[tid] = kprobe:vfs_read with {{ bytes = args.count, who = comm }} -> kretprobe:vfs_read
         {SYS_ENTER} /has_key(read[tid])/ {{ @in[read[tid].who] = sum(read[tid].bytes); @age = max(read[tid].ns); }}"
    ));
    let block = script.blocks.last().unwrap();
    assert!(matches!(
        block.predicate,
        Some(TypedExpr {
            kind: TypedExprKind::OpenStart {
                pair: 0,
                part: StartPart::Open,
                ..
            },
            ..
        })
    ));
    let TypedStmt::Update { keys, value, .. } = &block.stmts[0] else {
        panic!("{:?}", block.stmts)
    };
    assert_eq!(keys[0].ty, Type::Str { len: COMM_LEN });
    assert!(matches!(
        value.as_ref().unwrap().kind,
        TypedExprKind::OpenStart {
            part: StartPart::Kept(0),
            ..
        }
    ));
    let pair = "pair read[tid] = kprobe:vfs_read with { bytes = args.count } -> kretprobe:vfs_read";
    for (text, message) in [
        (format!("{SYS_ENTER} {{ @ = read[tid]; }}"), "needs a part"),
        (
            format!("{SYS_ENTER} {{ @ = read[tid].nope; }}"),
            "has no `nope`",
        ),
        (
            format!("{SYS_ENTER} {{ @ = read[comm].ns; }}"),
            "different key",
        ),
        (
            format!("{SYS_ENTER} {{ @ = read[tid, 1].ns; }}"),
            "different key",
        ),
        (
            "END { printf(\"%d\", read[1].ns); }".to_string(),
            "only be read in probes",
        ),
        (
            format!("{SYS_ENTER} {{ @ = args.args[0, 1]; }}"),
            "takes one index",
        ),
    ] {
        let err = check_err(&format!("{pair}\n{text}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_pairs() {
    let script = check_ok(
        "pair read[tid] = kprobe:vfs_read with { bytes = args.count } -> kretprobe:vfs_read
             tracepoint:raw_syscalls:sys_enter { @x = 1; }
             read:end /read.ns > 1000/ { $us = read.ns / 1000; @us[comm] = hist($us); }
             read:end { $us = read.bytes; @bytes = sum($us); }",
    );
    assert_eq!(
        script.pairs,
        [PairInfo {
            name: "read".to_string(),
            key: vec![Type::U64],
            captures: vec!["bytes".to_string()],
            capture_types: vec![Type::U64],
            nested: false,
            handlers: 2,
            start: vec!["kprobe:vfs_read".to_string()],
            end: vec!["kretprobe:vfs_read".to_string()],
            span: script.pairs[0].span,
        }]
    );
    // The start is where the pair is declared, and the end is where its last
    // handler is.
    let kinds: Vec<&str> = script.blocks.iter().map(|b| b.attach[0].kind()).collect();
    assert_eq!(kinds, ["kprobe", "tracepoint", "kretprobe"]);
    let TypedStmt::PairEnd { vars, handlers, .. } = &script.blocks[2].stmts[0] else {
        panic!("{:?}", script.blocks[2].stmts)
    };
    assert_eq!(handlers.len(), 2);
    // The variables are ns and bytes, and then the $us of each handler.
    assert_eq!(vars, &[0, 1]);
    assert_eq!(script.blocks[2].vars.len(), 4);
    // Each probe has its own key, and strings are padded to the longer one.
    let script = check_ok(
        "pair x = tracepoint:sched:sched_wakeup[args.comm] -> tracepoint:sched:sched_switch[args.next_comm]",
    );
    assert_eq!(script.pairs[0].key, [Type::Str { len: 16 }]);
    let script = check_ok(
        "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read interval:s:5 { print(open(x)); }",
    );
    assert!(matches!(
        script.blocks.last().unwrap().stmts[..],
        [TypedStmt::PrintOpen { pair: 0, .. }]
    ));
    for (text, code, message) in [
        (
            "pair x = kprobe:a -> kprobe:b",
            Code::InvalidPair,
            "needs a key",
        ),
        (
            "pair x[tid] = kprobe:vfs_read[tid] -> kretprobe:vfs_read",
            Code::InvalidPair,
            "not both",
        ),
        (
            "pair x = kprobe:vfs_read[tid] -> kretprobe:vfs_read",
            Code::InvalidPair,
            "both need one",
        ),
        (
            "pair x[tid] = kprobe:vfs_read with { ns = 1 } -> kretprobe:vfs_read",
            Code::InvalidPair,
            "two values called `ns`",
        ),
        (
            "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read x:start { }",
            Code::InvalidProbe,
            "`x:end`",
        ),
        (
            "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read x:end { @ = hist(x.bytes); }",
            Code::UnknownName,
            "has no `bytes`",
        ),
        (
            "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read kprobe:vfs_write { @ = hist(x.ns); }",
            Code::Unsupported,
            "only be read in `x:end`",
        ),
        (
            "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read[comm]",
            Code::InvalidPair,
            "not both",
        ),
        (
            "pair x = kprobe:vfs_read[tid] -> kretprobe:vfs_read[comm]",
            Code::MapKeyMismatch,
            "at one probe but",
        ),
        (
            "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read x:end { $a = 1; } x:end { @ = sum($a); }",
            Code::UnsetVariable,
            "`$a`",
        ),
        (
            "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read END { print(open(y)); }",
            Code::UnknownName,
            "no pair called `y`",
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
        assert!(
            err.message.contains(message) || err.notes.iter().any(|n| n.contains(message)),
            "{text}: {}",
            err.message
        );
    }
}

#[test]
fn substitutes_script_arguments() {
    let check_params = |text: &str, params: &[&str]| {
        let source = Source::new("-e", text).unwrap();
        let params: Vec<String> = params.iter().map(|p| p.to_string()).collect();
        check_with_params(
            &source,
            &parse(&source).unwrap(),
            &FakeTarget::new(),
            &params,
            None,
        )
    };
    let checked = check_params(
            "tracepoint:raw_syscalls:sys_enter /pid == $1 && comm == str($2) && $# == 3/ { @[$3] = count(); }",
            &["42", "bash", "-0x10"],
        )
        .unwrap();
    let key = first_key(&checked.script);
    assert_eq!(
        (&key.kind, key.ty),
        (&TypedExprKind::Int(-16i64 as u64), Type::I64)
    );
    let predicate = checked.script.blocks[0].predicate.as_ref().unwrap();
    let mut constants = Vec::new();
    let mut block = checked.script.blocks[0].clone();
    for_each_expr(&mut block, &mut |e| {
        if let TypedExprKind::Int(_) | TypedExprKind::Str(_) = e.kind {
            constants.push(e.kind.clone());
        }
    });
    assert!(constants.contains(&TypedExprKind::Int(42)), "{predicate:?}");
    assert!(constants.contains(&TypedExprKind::Str(b"bash".to_vec())));
    assert!(constants.contains(&TypedExprKind::Int(3)));
    for (text, params, code, message) in [
        (
            "BEGIN { printf(\"%d\\n\", $2); }",
            &["1"][..],
            Code::MissingArgument,
            "only 1 argument was given",
        ),
        (
            "BEGIN { printf(\"%d\\n\", $1); }",
            &[][..],
            Code::MissingArgument,
            "no arguments were given",
        ),
        (
            "BEGIN { printf(\"%d\\n\", $1); }",
            &["abc"][..],
            Code::TypeMismatch,
            "isn't an integer",
        ),
        (
            "BEGIN { $1 = 2; }",
            &["1"][..],
            Code::TypeMismatch,
            "can't be set",
        ),
        (
            "tracepoint:$1:x { }",
            &[][..],
            Code::MissingArgument,
            "no arguments were given",
        ),
        (
            "tracepoint:$1:x { }",
            &["a b"][..],
            Code::InvalidProbe,
            "\"a b\", which can't be part of a probe",
        ),
        (
            "tracepoint:$1:x { }",
            &["\u{1b}[2J"][..],
            Code::InvalidProbe,
            "\"\\u{1b}[2J\"",
        ),
    ] {
        let err = check_params(text, params).unwrap_err();
        assert_eq!(err.code, code, "{text}");
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

fn check_options(text: &str, params: &[&str]) -> Result<Checked, Diagnostic> {
    let source = Source::new("-e", text).unwrap();
    let params: Vec<String> = params.iter().map(|p| p.to_string()).collect();
    check_with_params(
        &source,
        &parse(&source).unwrap(),
        &FakeTarget::new(),
        &params,
        None,
    )
}

#[test]
fn reads_named_options() {
    let text = "tracepoint:raw_syscalls:sys_enter {
        @[getopt(\"pid\", 7), getopt(\"name\", \"sh\"), getopt(\"all\"), $1, $#] = count();
    }";
    let key = |params: &[&str]| {
        let checked = check_options(text, params).unwrap();
        let TypedStmt::Update { keys, .. } = &checked.script.blocks[0].stmts[0] else {
            panic!("not an update");
        };
        keys.iter().map(|k| k.kind.clone()).collect::<Vec<_>>()
    };
    let (int, string) = (TypedExprKind::Int, |s: &str| {
        TypedExprKind::Str(s.as_bytes().to_vec())
    });
    assert_eq!(key(&["5"]), [int(7), string("sh"), int(0), int(5), int(1)]);
    // Options don't count for `$1` and so on, wherever they are.
    assert_eq!(
        key(&["--pid=0x10", "5", "--name=a=b", "--all"]),
        [int(16), string("a=b"), int(1), int(5), int(1)]
    );
    assert_eq!(
        key(&["--name=", "--all=false", "5", "--pid=-1"]),
        [int(u64::MAX), string(""), int(0), int(5), int(1)]
    );
}

#[test]
fn refuses_options_that_dont_fit() {
    let script = |value: &str| format!("BEGIN {{ print({value}); }}");
    for (value, params, code, message) in [
        (
            "getopt(\"pid\", 0)",
            &["--pdi=5"][..],
            Code::UnknownName,
            "no option `--pdi`",
        ),
        (
            "1",
            &["--pid=5"][..],
            Code::UnknownName,
            "no option `--pid`",
        ),
        (
            "getopt(\"pid\", 0)",
            &["--pid"][..],
            Code::MissingArgument,
            "needs a value",
        ),
        (
            "getopt(\"pid\", 0)",
            &["--pid=sh"][..],
            Code::TypeMismatch,
            "isn't an integer",
        ),
        (
            "getopt(\"all\")",
            &["--all=5"][..],
            Code::TypeMismatch,
            "`true` or `false`",
        ),
        (
            "getopt(\"pid\", 0)",
            &["--pid=1", "--pid=2"][..],
            Code::DuplicateName,
            "given twice",
        ),
        (
            "getopt(\"pid\", nsecs)",
            &[][..],
            Code::TypeMismatch,
            "must be a constant",
        ),
        (
            "getopt(\"a b\", 0)",
            &[][..],
            Code::TypeMismatch,
            "must be a string literal",
        ),
        (
            "getopt()",
            &[][..],
            Code::WrongArgCount,
            "takes an option's name",
        ),
    ] {
        let err = check_options(&script(value), params).unwrap_err();
        assert_eq!(err.code, code, "{value} {params:?}");
        assert!(err.message.contains(message), "{value}: {}", err.message);
    }
}

#[test]
fn puts_script_arguments_in_probe_names() {
    let check_params = |text: &str, params: &[&str]| {
        let source = Source::new("-e", text).unwrap();
        let params: Vec<String> = params.iter().map(|p| p.to_string()).collect();
        check_with_params(
            &source,
            &parse(&source).unwrap(),
            &FakeTarget::new(),
            &params,
            None,
        )
        .unwrap_or_else(|d| panic!("{}", d.render(&source)))
    };
    let probes = |checked: &Checked| -> Vec<String> {
        checked
            .script
            .blocks
            .iter()
            .flat_map(|b| &b.attach)
            .map(|a| a.name())
            .collect()
    };
    let checked = check_params(
        "tracepoint:raw_syscalls:$1, t:$2 { @[probe] = count(); }",
        &["sys_enter", "sched:sched_switch"],
    );
    assert_eq!(
        probes(&checked),
        [
            "tracepoint:raw_syscalls:sys_enter",
            "tracepoint:sched:sched_switch"
        ]
    );
    // The argument is a whole probe, including its kind.
    let checked = check_params("$1 { }", &["t:raw_syscalls:sys_enter"]);
    assert_eq!(probes(&checked), ["tracepoint:raw_syscalls:sys_enter"]);
}

#[test]
fn casts_integers_and_pointers() {
    // Integer casts become masks and shifts, so evaluating the constant shows
    // their results.
    for (text, value) in [
        ("(u8)0x1ff", 0xff),
        ("(u32)-1", 0xffff_ffff),
        ("(s8)0xff", u64::MAX),
        ("(int16)0x8000", 0xffff_ffff_ffff_8000),
        ("(s32)0x7fffffff", 0x7fff_ffff),
        ("(u64)-1", u64::MAX),
    ] {
        let script = check_ok(&format!(
            "tracepoint:raw_syscalls:sys_enter /{text} == 0/ {{ }}"
        ));
        let TypedExprKind::Binary { lhs, .. } = &script.blocks[0].predicate.as_ref().unwrap().kind
        else {
            panic!()
        };
        assert_eq!(evaluate(lhs, &[]), value, "{text}");
    }
    let script = check_ok("tracepoint:raw_syscalls:sys_enter { @[(s8)pid, (u16)pid] = count(); }");
    assert_eq!(script.maps[0].key, [Type::I64, Type::U64]);
    // A struct cast can be used to read members through BTF.
    let script = check_ok("kprobe:vfs_read { @[((struct file *)args.buf)->f_flags] = count(); }");
    assert!(matches!(
        first_key(&script).kind,
        TypedExprKind::Load {
            size: 4,
            user: false,
            ..
        }
    ));
    let err = check_err("kprobe:vfs_read { @[((struct nope *)args.buf)->x] = count(); }");
    assert_eq!(err.code, Code::UnknownName);
    let err = check_err("uprobe:fake:main { @[((struct file *)args.arg0)->f_flags] = count(); }");
    assert_eq!(err.code, Code::Unsupported);
    assert!(err.message.contains("user memory"), "{}", err.message);
}

#[test]
fn keeps_and_reads_map_values() {
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter { @start[tid] = nsecs; @last = pid; }
             tracepoint:sched:sched_switch /@start[tid] != 0/ {
                 @us = hist((nsecs - @start[tid]) / 1000);
                 delete(@start[tid]);
             }",
    );
    assert_eq!(script.maps[0].value, MapValue::Value { signed: false });
    assert_eq!(script.maps[0].value.name(), "uint");
    assert_eq!(script.maps[1].value, MapValue::Value { signed: false });
    let predicate = script.blocks[1].predicate.as_ref().unwrap();
    let TypedExprKind::Binary { lhs, .. } = &predicate.kind else {
        panic!("{predicate:?}")
    };
    assert!(matches!(&lhs.kind, TypedExprKind::MapRead { map: MapId(0), keys } if keys.len() == 1));
    // Assigning a signed value makes the map signed.
    let script =
        check_ok("tracepoint:raw_syscalls:sys_enter { @x[pid] = @x[pid] + 1; @x[pid] = pid; }");
    assert_eq!(script.maps[0].value, MapValue::Value { signed: true });
    for (text, code, message) in [
        (
            "tracepoint:raw_syscalls:sys_enter { @n = count(); @x = @n; }",
            Code::Unsupported,
            "each CPU keeps apart",
        ),
        (
            "tracepoint:raw_syscalls:sys_enter { @x = @nope; }",
            Code::UnknownName,
            "unknown map `@nope`",
        ),
        (
            "tracepoint:raw_syscalls:sys_enter { @x = kstack; }",
            Code::Unsupported,
            "only hold integers, strings and tuples",
        ),
        (
            "tracepoint:raw_syscalls:sys_enter { @x = 1; @x = count(); }",
            Code::MapValueMismatch,
            "assigned values",
        ),
        (
            "tracepoint:raw_syscalls:sys_enter { @s = stats(1); } END { printf(\"%d\\n\", @s); }",
            Code::Unsupported,
            "aren't one number",
        ),
        (
            "tracepoint:raw_syscalls:sys_enter { @x[1] = 1; } END { printf(\"%d\\n\", @x[ntop(1)]); }",
            Code::Unsupported,
            "only look up integers and strings",
        ),
        ("BEGIN { @x = 1; }", Code::Unsupported, "kernel probes"),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}");
        assert!(
            err.message.contains(message) || err.notes.iter().any(|n| n.contains(message)),
            "{text}: {}",
            err.message
        );
    }
}

#[test]
fn keeps_strings_in_maps() {
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter { @name[tid] = comm; self->who = comm; }
         kprobe:vfs_read /@name[tid] == \"sh\"/ {
             @long[1] = str(args.buf); @long[2] = @name[tid];
             printf(\"%s %s\\n\", @name[tid], self->who);
         }
         END { printf(\"%s\\n\", @long[2]); }",
    );
    assert_eq!(script.maps[0].value, MapValue::Str { len: COMM_LEN });
    assert_eq!(script.maps[1].value, MapValue::Str { len: COMM_LEN });
    // This is the length of the longest string assigned.
    assert_eq!(script.maps[2].value, MapValue::Str { len: 64 });
    assert_eq!(script.maps[2].value.name(), "string[64]");
    for (text, message) in [
        ("@s = comm; @s = 1", "holds string values"),
        ("@s = 1; @s = comm", "holds assigned values"),
        ("@s = comm; zero(@s)", "holds strings, so `zero()`"),
        ("@s[1] = comm; trunc(@s, 1)", "holds strings, so `trunc()`"),
        (
            "@s = comm; normalize(@s, 2)",
            "holds strings, so `normalize()`",
        ),
        ("@s = comm; @t = @s + 1", "string"),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ {text}; }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    // Without a count, `trunc()` only empties the map.
    check_ok(&format!(
        "{SYS_ENTER} {{ @s = comm; trunc(@s); clear(@s); }}"
    ));
}

#[test]
fn keeps_tuples() {
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter {
             $t = (pid, comm);
             $t = (1, \"sh\");
             @last[tid] = $t;
             @last[tid] = (-1, \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\");
             $u = @last[tid];
             printf(\"%s %d %s\\n\", $t, $t.0 + @last[tid].0, @last[tid].1);
         }
         END { $e = @last[1]; printf(\"%s %s\\n\", @last[1], $e.1); }",
    );
    let comm = Type::Str { len: COMM_LEN };
    // Each element is wide enough for every value assigned: signed, and with
    // the length of the longest string.
    let widest = Type::tuple(&[Type::I64, Type::Str { len: 64 }]);
    let Type::Tuple(elements) = widest else {
        unreachable!()
    };
    assert_eq!(script.maps[0].value, MapValue::Tuple(elements));
    assert_eq!(script.maps[0].value.name(), "(int, string[64])");
    assert_eq!(
        script.blocks[0].var_types,
        [Type::tuple(&[Type::I64, comm]), widest]
    );
    assert_eq!(script.blocks[0].vars, [24, 72]);
    assert_eq!(script.formats[0].args[0], Type::tuple(&[Type::I64, comm]));
    // Tuple types are interned, so the same elements give the same type.
    assert_eq!(
        Type::tuple(&[Type::I64, comm]),
        Type::tuple(&[Type::I64, comm])
    );
    // An element of a tuple that is written out is the element itself.
    let script = check_ok(&format!("{SYS_ENTER} {{ @x = (1, pid).1; }}"));
    let TypedStmt::Update { value, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    assert_eq!(
        value.as_ref().unwrap().kind,
        TypedExprKind::Builtin(Builtin::Pid)
    );

    for (text, message) in [
        (
            "$t = (1, 2); $t = 3",
            "holds a tuple (int, int), so it can't",
        ),
        (
            "$t = (1, 2); $t = (1, 2, 3)",
            "can't be set to a tuple (int, int, int)",
        ),
        ("$t = (1, 2); $t = (1, comm)", "can't be set"),
        ("$t = 3; $t = (1, 2)", "can't be set"),
        ("@t = (1, 2); @t = 3", "holds tuple values"),
        ("@t = (1, 2); @t = (comm, 2)", "holds tuple values"),
        ("@t = (1, 2); zero(@t)", "holds tuples, so `zero()`"),
        (
            "$t = (1, kstack)",
            "a tuple can only hold integers and strings",
        ),
        (
            "$t = (1, (2, 3))",
            "a tuple can only hold integers and strings",
        ),
        (
            "$t = (1, 2, 3, 4, 5, 6, 7, 8, 9)",
            "9 elements, over the limit of 8",
        ),
        (
            "$t = (1, 2); $x = $t.2",
            "this tuple has 2 elements, so there is no `.2`",
        ),
        (
            "$x = pid.0",
            "`.0` takes an element of a tuple, but this is an integer",
        ),
        ("$t = (1, 2); $x = $t + 1", "must be an integer"),
        (
            "$t = (1, 2); if ($t == $t) {}",
            "can only be assigned to a variable or a map",
        ),
        (
            "@[(1, 2)] = count()",
            "can only be assigned to a variable or a map",
        ),
        (
            "$t = (1, 2); printf(\"%d\\n\", $t)",
            "needs an integer, but this is a tuple",
        ),
        ("@t = (1, 2); $x = @t ? 1 : 2", "must be an integer"),
        ("$x = 1 ? (1, 2) : (3, 4)", "can only be assigned"),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ {text}; }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    let err = check_err("pair x[tid] = kprobe:vfs_read with { t = (1, 2) } -> kretprobe:vfs_read");
    assert!(
        err.message.contains("can't keep a tuple"),
        "{}",
        err.message
    );
}

#[test]
fn reads_maps_in_userspace() {
    // In userspace, aggregates can be read, a key can contain another read,
    // `has_key()` works, and a key can be a string.
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter { @n[comm] = count(); @s[pid] = sum(-1); @a = avg(1); @i[1] = 2; }
         END { $x = @n[\"sh\"] + @s[@i[1]] + @a; if (has_key(@i[1])) { printf(\"%d\\n\", $x); } }",
    );
    let TypedStmt::Let { value, .. } = &script.blocks[1].stmts[0] else {
        panic!("{:?}", script.blocks[1].stmts)
    };
    // count() is unsigned and the sum() of a signed value is signed, so the
    // result is signed.
    assert_eq!(value.ty, Type::I64);
    let TypedStmt::If { cond, .. } = &script.blocks[1].stmts[1] else {
        panic!("{:?}", script.blocks[1].stmts)
    };
    assert!(matches!(cond.kind, TypedExprKind::HasKey { .. }));
}

#[test]
fn checks_time_and_identity_builtins() {
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter { @[uid, gid, cgroup, nsecs / 1000, elapsed] = count(); }",
    );
    let keys: Vec<_> = match &script.blocks[0].stmts[0] {
        TypedStmt::Update { keys, .. } => keys.iter().map(|k| k.ty).collect(),
        other => panic!("{other:?}"),
    };
    // A literal is signed, so the division is too.
    assert_eq!(
        keys,
        [Type::U64, Type::U64, Type::U64, Type::I64, Type::U64]
    );
    // Userspace blocks can use the time, but nothing about a task.
    check_ok("BEGIN { printf(\"%d %d\\n\", nsecs, elapsed); }");
    assert_eq!(
        check_err("BEGIN { printf(\"%d\\n\", uid); }").code,
        Code::Unsupported
    );
    assert_eq!(
        check_err("END { printf(\"%d\\n\", ppid); }").code,
        Code::Unsupported
    );
    // `func` is the name of the function as a string, so there is one block
    // per function.
    let script = check_ok("kprobe:vfs_read, kprobe:vfs_write { @[func] = count(); }");
    assert_eq!(script.blocks.len(), 2);
    assert_eq!(
        first_key(&script).kind,
        TypedExprKind::Str(b"vfs_read".to_vec())
    );
    assert_eq!(
        check_err("tracepoint:raw_syscalls:sys_enter { @[func] = count(); }").code,
        Code::Unsupported
    );
}

#[test]
fn reads_ppid_and_curtask_members_through_btf() {
    let script = check_ok("tracepoint:raw_syscalls:sys_enter { @[ppid, curtask->pid] = count(); }");
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    // ppid is the tgid of curtask->real_parent.
    let TypedExprKind::Load { ptr, size: 4, .. } = &keys[0].kind else {
        panic!("{:?}", keys[0])
    };
    let TypedExprKind::Load { ptr, size: 8, .. } = &ptr.kind else {
        panic!("{ptr:?}")
    };
    assert_eq!(ptr.kind, TypedExprKind::Builtin(Builtin::CurTask));
    assert!(matches!(keys[1].kind, TypedExprKind::Load { size: 4, .. }));
    assert_eq!(keys[0].ty, Type::I64);

    // These are the parent's name, and the name and ID of the thread group
    // leader.
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter { @[pcomm, leader_comm, leader_tid] = count(); }",
    );
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    assert_eq!(keys[0].ty, Type::Str { len: COMM_LEN });
    assert_eq!(keys[1].ty, Type::Str { len: COMM_LEN });
    let TypedExprKind::Load {
        ptr,
        offset: 0,
        size: 4,
        ..
    } = &keys[2].kind
    else {
        panic!("{:?}", keys[2])
    };
    assert!(
        matches!(
            &ptr.kind,
            TypedExprKind::Load {
                offset: 32,
                size: 8,
                ..
            }
        ),
        "{ptr:?}"
    );
    assert_eq!(
        check_err("END { printf(\"%s\\n\", pcomm); }").code,
        Code::Unsupported
    );
}

#[test]
fn fills_in_the_commands_process_id() {
    let mut script = check_ok(
        "BEGIN { printf(\"%d\\n\", cpid); } tracepoint:raw_syscalls:sys_enter /pid == cpid/ { }",
    );
    let mut without = script.clone();
    fill_cpid(&mut script, Some(4321)).unwrap();
    let mut found = Vec::new();
    visit_exprs(&[], script.blocks[1].predicate.as_ref(), &mut |e| {
        found.push(e.kind.clone())
    });
    assert!(found.contains(&TypedExprKind::Int(4321)), "{found:?}");
    let err = fill_cpid(&mut without, None).unwrap_err();
    assert_eq!(err.code, Code::Unsupported);
    assert_eq!(err.span, Span::new(23, 27));
}

#[test]
fn reads_ids_in_a_pid_namespace() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @[pid(curr_ns), tid(curr_ns), pid(init), tid(init)] = count(); }}"
    ));
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    let kinds: Vec<_> = keys.iter().map(|k| k.kind.clone()).collect();
    assert_eq!(
        kinds,
        [Builtin::NsPid, Builtin::NsTid, Builtin::Pid, Builtin::Tid].map(TypedExprKind::Builtin)
    );
    for text in ["pid(1)", "tid(curr)", "pid(init, init)"] {
        let err = check_err(&format!("{SYS_ENTER} {{ @[{text}] = count(); }}"));
        assert_eq!(err.code, Code::TypeMismatch, "{text}");
    }
    assert_eq!(
        check_err("BEGIN { printf(\"%d\\n\", pid(curr_ns)); }").code,
        Code::Unsupported
    );
}

#[test]
fn swaps_bytes_at_the_width_of_the_value() {
    let swapped = |text: &str| {
        let script = check_ok(&format!("BEGIN {{ printf(\"%d\\n\", {text}); }}"));
        let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[0] else {
            panic!()
        };
        evaluate(&args[0], &[])
    };
    assert_eq!(swapped("bswap(0x0102)"), 0x0201_0000_0000_0000);
    assert_eq!(swapped("bswap((u16)0x0102)"), 0x0201);
    assert_eq!(swapped("bswap((u32)0xaabb0102)"), 0x0201_bbaa);
    assert_eq!(swapped("bswap((u8)0x1234)"), 0x34);
    // The width of a tracepoint field comes from its type.
    let script = check_ok(&format!("{SYS_ENTER} {{ @[bswap(args.id)] = count(); }}"));
    assert!(
        matches!(
            first_key(&script).kind,
            TypedExprKind::Swap { width: 8, .. }
        ),
        "{:?}",
        first_key(&script)
    );
}

#[test]
fn works_out_sizes_offsets_and_addresses() {
    let constant = |text: &str| {
        let script = check_ok(&format!("{SYS_ENTER} {{ @[{text}] = count(); }}"));
        match &first_key(&script).kind {
            TypedExprKind::Int(n) => *n,
            other => panic!("{text}: {other:?}"),
        }
    };
    assert_eq!(constant("sizeof(struct task_struct)"), 40);
    assert_eq!(constant("sizeof(u16)"), 2);
    assert_eq!(constant("sizeof(curtask->comm)"), 16);
    assert_eq!(constant("sizeof(comm)"), 16);
    assert_eq!(constant("sizeof(pid)"), 8);
    assert_eq!(constant("offsetof(struct task_struct, comm)"), 16);
    assert_eq!(constant("offsetof(struct task_struct, group_leader)"), 32);
    assert_eq!(constant("pton(\"10.1.2.3\")"), 0x0302_010a);
    // `container_of()` goes from a member to the struct that contains it.
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @[container_of((u64)curtask + 16, struct task_struct, comm)->pid] = count(); }}"
    ));
    assert!(matches!(
        first_key(&script).kind,
        TypedExprKind::Load { .. }
    ));
    check_ok(&format!("{SYS_ENTER} /is_err(curtask)/ {{ }}"));
    for (text, code) in [
        ("sizeof(struct nope)", Code::UnknownName),
        ("offsetof(struct task_struct, nope)", Code::UnknownName),
        ("offsetof(struct task_struct, comm.x)", Code::UnknownName),
        ("offsetof(task_struct, comm)", Code::WrongArgCount),
        ("pton(\"::1\")", Code::Unsupported),
        ("pton(\"1.2.3\")", Code::TypeMismatch),
        ("container_of(curtask, comm)", Code::WrongArgCount),
        (
            "sizeof(1) + offsetof(struct task_struct, struct x)",
            Code::TypeMismatch,
        ),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ @[{text}] = count(); }}"));
        assert_eq!(err.code, code, "{text}: {}", err.message);
    }
}

#[test]
fn reads_helpers_and_the_number_of_cpus() {
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter { @[rand, numaid, jiffies, ncpus] = count(); }",
    );
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    let kinds: Vec<_> = keys.iter().map(|k| k.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            TypedExprKind::Builtin(Builtin::Rand),
            TypedExprKind::Builtin(Builtin::NumaId),
            TypedExprKind::Builtin(Builtin::Jiffies),
            TypedExprKind::Int(4),
        ]
    );
    // ncpus is a constant, so userspace blocks can use it.
    check_ok("BEGIN { printf(\"%d\\n\", ncpus); }");
    assert_eq!(
        check_err("BEGIN { printf(\"%d\\n\", rand); }").code,
        Code::Unsupported
    );
}

#[test]
fn types_usdt_arguments() {
    let script = check_ok(
        "usdt:fake:app:start { @[args.arg0, args.arg1, args.arg2, args.arg3] = count(); }",
    );
    // Each site has its own block, because its arguments are in different
    // places.
    assert_eq!(script.blocks.len(), 2);
    let keys = |block: &TypedBlock| match &block.stmts[0] {
        TypedStmt::Update { keys, .. } => keys.clone(),
        other => panic!("{other:?}"),
    };
    let first = keys(&script.blocks[0]);
    assert_eq!(
        first[0].kind,
        TypedExprKind::Arg {
            offset: crate::arch::register_offset("rdi").unwrap(),
            size: 8
        }
    );
    assert_eq!(
        (&first[1].kind, first[1].ty),
        (
            &TypedExprKind::Arg {
                offset: crate::arch::register_offset("esi").unwrap(),
                size: 4
            },
            Type::I64
        )
    );
    assert!(
        matches!(
            &first[2].kind,
            TypedExprKind::Load { offset, size: 8, user: true, .. } if *offset == -8i32 as u32
        ),
        "{:?}",
        first[2]
    );
    assert_eq!(first[3].kind, TypedExprKind::Int(7));
    let second = keys(&script.blocks[1]);
    assert_eq!(
        second[0].kind,
        TypedExprKind::Arg {
            offset: crate::arch::register_offset("rax").unwrap(),
            size: 8
        }
    );
    assert_eq!(
        script.blocks[0].attach[0].name(),
        "usdt:/bin/fake:app:start"
    );
    // `str()` of a pointer that is in memory reads user memory through that
    // pointer.
    let script = check_ok("usdt:fake:app:other { @[str(args.arg0)] = count(); }");
    let TypedExprKind::ReadStr { ptr, user: true } = &first_key(&script).kind else {
        panic!()
    };
    assert!(matches!(ptr.kind, TypedExprKind::Load { user: true, .. }));
    // A probe guarded by a semaphore has the file offset of the semaphore, and
    // there is a warning that the kernel will raise it.
    let source = Source::new("-e", "usdt:fake:app:guarded { @ = count(); }").unwrap();
    let checked = check(&source, &parse(&source).unwrap(), &FakeTarget::new()).unwrap();
    assert!(matches!(
        checked.script.blocks[0].attach[..],
        [AttachPoint::Usdt {
            semaphore: Some(0x4000),
            ..
        }]
    ));
    assert_eq!(checked.warnings[0].code, Code::UsdtSemaphore);
    assert!(checked.warnings[0].message.contains("`app:guarded` is"));
    let source = Source::new("-e", "usdt:fake:app:* { @ = count(); }").unwrap();
    let checked = check(&source, &parse(&source).unwrap(), &FakeTarget::new()).unwrap();
    assert_eq!(checked.script.blocks.len(), 4);
    assert_eq!(checked.warnings[0].code, Code::UsdtSemaphore);
    let err = check_err("usdt:fake:nope { @ = count(); }");
    assert_eq!(err.code, Code::ProbeNotFound);
}

#[test]
fn explains_what_user_probes_cant_see() {
    for (text, code, message) in [
        (
            "uprobe:fake:nope { @ = count(); }",
            Code::ProbeNotFound,
            "/bin/fake has no function matching `nope`",
        ),
        (
            "uprobe:nothing:main { @ = count(); }",
            Code::ProbeNotFound,
            "can't use `nothing`",
        ),
        (
            "uprobe:fake { @ = count(); }",
            Code::InvalidProbe,
            "`uprobe:fake` isn't a valid uprobe",
        ),
        (
            "uprobe:fake:elsewhere { @ = count(); }",
            Code::ProbeNotFound,
            "`elsewhere` in /bin/fake isn't in a part of the file that is loaded",
        ),
        (
            "uretprobe:fake:main { @[args.arg0] = count(); }",
            Code::ProbeUnverified,
            "can't read the arguments of uretprobe `main`",
        ),
        (
            "uprobe:fake:main { @[retval] = count(); }",
            Code::Unsupported,
            "uprobe `main` has no `retval`",
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
        assert!(err.message.starts_with(message), "{text}: {}", err.message);
    }
}

#[test]
fn keeps_stacks_to_map_keys() {
    let script = check_ok("profile:hz:99 { @[kstack, ustack, comm] = count(); }");
    assert_eq!(
        script.maps[0].key,
        [Type::KSTACK, Type::USTACK, Type::Str { len: COMM_LEN }]
    );
    for text in [
        "profile:hz:99 { printf(\"%d\\n\", kstack); }",
        "profile:hz:99 { $s = ustack; }",
        "profile:hz:99 /kstack == kstack/ { @ = count(); }",
    ] {
        let err = check_err(text);
        assert_eq!(err.code, Code::TypeMismatch, "{text}");
        assert!(
            err.message
                .ends_with("can only be a map key, as in `@[kstack] = count()`")
                || err
                    .message
                    .ends_with("can only be a map key, as in `@[ustack] = count()`"),
            "{text}: {}",
            err.message
        );
    }
    let err = check_err("profile:hz:99 { @ = sum(kstack); }");
    assert_eq!(err.code, Code::TypeMismatch);
    let err = check_err("BEGIN { @[kstack] = count(); }");
    assert_eq!(err.code, Code::Unsupported, "{}", err.message);
}

#[test]
fn reads_software_and_hardware_events() {
    let names = |text: &str| -> Vec<String> {
        let script = check_ok(&format!("{text} {{ @[comm] = count(); }}"));
        let points = script.blocks.iter().flat_map(|b| &b.attach);
        points.map(AttachPoint::name).collect()
    };
    assert_eq!(names("software:page-faults"), ["software:page-faults:100"]);
    assert_eq!(names("s:faults:200"), ["software:page-faults:200"]);
    assert_eq!(names("software:major-faults"), ["software:major-faults:1"]);
    assert_eq!(names("software:cpu"), ["software:cpu-clock:1000000"]);
    assert_eq!(names("h:cycles"), ["hardware:cpu-cycles:1000000"]);
    // The same event twice is only one probe, but the two kinds need separate
    // programs.
    assert_eq!(
        names("software:cs, software:context-switches:1000"),
        ["software:context-switches:1000"]
    );
    let script = check_ok("software:cs, hardware:cycles, profile:hz:9 { @ = count(); }");
    assert_eq!(script.blocks.len(), 3);
    for (text, code, message) in [
        (
            "software:nope { }",
            Code::ProbeNotFound,
            "there is no software event `nope`",
        ),
        (
            "hardware:page-faults { }",
            Code::ProbeNotFound,
            "there is no hardware event",
        ),
        ("software { }", Code::InvalidProbe, "isn't a valid"),
        (
            "software:cs:1:2 { }",
            Code::InvalidProbe,
            "isn't a valid software probe",
        ),
        (
            "software:cs:0 { }",
            Code::InvalidProbe,
            "once every 0 events",
        ),
        (
            "hardware:cycles:9223372036854775808 { }",
            Code::InvalidProbe,
            "can't fire once every",
        ),
        (
            "software:cs:x { }",
            Code::InvalidProbe,
            "isn't a whole number",
        ),
        (
            "software:cpu-clock:1000 { }",
            Code::InvalidProbe,
            "counts nanoseconds",
        ),
        (
            "software:cs { @[args.x] = count(); }",
            Code::ProbeUnverified,
            "they have no arguments",
        ),
        (
            "hardware:cycles { @[retval] = count(); }",
            Code::Unsupported,
            "hardware probes have no `retval`",
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    // There is a warning if the probe fires far more often than by default.
    let busy = |text: &str| {
        let checked = check_with(text, &FakeTarget::new()).unwrap();
        busy_probe_warnings(&checked.script).len()
    };
    assert_eq!(busy("software:page-faults:1 { @ = count(); }"), 1);
    assert_eq!(
        busy("software:page-faults:1 /pid == 1/ { @ = count(); }"),
        0
    );
    assert_eq!(busy("software:page-faults { @ = count(); }"), 0);
    assert_eq!(busy("software:cpu-migrations:1 { @ = count(); }"), 0);
    assert_eq!(busy("software:cpu-clock:1000000 { @ = count(); }"), 0);
    assert_eq!(busy("hardware:cache-misses:1000 { @ = count(); }"), 1);
}

#[test]
fn types_raw_tracepoint_arguments() {
    // The names come from `__traceiter_NAME`. The tracepoint's own data isn't
    // included.
    let script = check_ok(
        "rt:sched_switch { @[args.prev->comm, args.next->pid, args.prev_state] = count(); }",
    );
    assert_eq!(
        script.blocks[0].attach[0].name(),
        "rawtracepoint:sched_switch"
    );
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    // The fourth argument is in the fourth group of 8 bytes.
    assert!(
        matches!(&keys[2].kind, TypedExprKind::Load { ptr, offset: 24, size: 4, user: false }
            if ptr.kind == TypedExprKind::Context),
        "{:?}",
        keys[2]
    );
    // Each has its own program, because its arguments can be in different
    // places.
    let script = check_ok("rawtracepoint:sched_* { @[probe] = count(); }");
    let names: Vec<String> = script.blocks.iter().map(|b| b.attach[0].name()).collect();
    assert_eq!(
        names,
        ["rawtracepoint:sched_switch", "rawtracepoint:sched_wakeup"]
    );
    for (text, code, message) in [
        (
            "rawtracepoint:nope { }",
            Code::ProbeNotFound,
            "tracepoint `nope` doesn't exist",
        ),
        (
            "rawtracepoint:nope* { }",
            Code::ProbeNotFound,
            "no tracepoint on this host matches",
        ),
        (
            "rawtracepoint:sched_switch { @[args.__data] = count(); }",
            Code::UnknownName,
            "has no argument `__data`",
        ),
        (
            "rawtracepoint:sched_switch { @[retval] = count(); }",
            Code::Unsupported,
            "tracepoints have no return value",
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    let checked = check_with(
        "rawtracepoint:sched_switch { @ = count(); }",
        &FakeTarget::new(),
    )
    .unwrap();
    assert_eq!(busy_probe_warnings(&checked.script).len(), 1);
    let mut target = FakeTarget::new();
    target.unknown = true;
    let err = check_with("rawtracepoint:sched_switch { }", &target).unwrap_err();
    assert_eq!(err.code, Code::ProbeUnverified);
}

#[test]
fn checks_iterators() {
    let script = check_ok(
        "it:task { @[args.task->comm, cpu] = count(); }
         iter:task_file { @f[args.task->tgid, args.fd, path(args.file->f_path)] = count(); }
         iter:task_vma { @v[path(args.vma->vm_file->f_path, 64)] = count(); }",
    );
    let names: Vec<String> = script.blocks.iter().map(|b| b.attach[0].name()).collect();
    assert_eq!(names, ["iter:task", "iter:task_file", "iter:task_vma"]);
    let AttachPoint::Iter {
        object, task, tgid, ..
    } = script.blocks[1].attach[0]
    else {
        panic!()
    };
    assert_eq!((object, task, tgid), (24, 8, 4));
    let TypedStmt::Update { keys, .. } = &script.blocks[1].stmts[0] else {
        panic!()
    };
    assert_eq!(
        keys[2].kind,
        TypedExprKind::Path {
            slot: 24,
            through: None,
            offset: 8
        }
    );
    let TypedStmt::Update { keys, .. } = &script.blocks[2].stmts[0] else {
        panic!()
    };
    assert_eq!(
        keys[0].kind,
        TypedExprKind::Path {
            slot: 16,
            through: Some(16),
            offset: 8
        }
    );
    // The current task is scry, regardless of the iterator's object.
    for expr in [
        "pid",
        "comm",
        "uid",
        "cgroup",
        "ppid",
        "curtask->pid",
        "kstack",
        "ustack",
        "pid(curr_ns)",
        "str(uptr(args.task))",
        "usym(args.task->pid)",
    ] {
        let err = check_err(&format!("iter:task {{ @[{expr}] = count(); }}"));
        assert!(
            err.message.contains("run in scry's own process"),
            "{expr}: {}",
            err.message
        );
    }
    for text in [
        "iter:task /pid == 1/ { @ = count(); }",
        "iter:task { self->x = 1; }",
    ] {
        let err = check_err(text);
        assert!(
            err.message.contains("run in scry's own process"),
            "{text}: {}",
            err.message
        );
    }
    for (text, message) in [
        (
            "iter:task { @[retval] = count(); }",
            "iterators have no return value",
        ),
        // The program can only go through one pointer.
        (
            "iter:task_file { @[path(args.task->group_leader->real_parent->comm)] = count(); }",
            "takes a `struct path`",
        ),
        ("iter:vma { }", "isn't an iterator"),
    ] {
        let err = check_err(text);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn reads_profile_rates() {
    let rate = |text: &str| {
        let script = check_ok(&format!("{text} {{ @[cpu] = count(); }}"));
        assert_eq!(
            first_key(&script).kind,
            TypedExprKind::Builtin(Builtin::Cpu)
        );
        match &script.blocks[0].attach[..] {
            [point @ AttachPoint::Profile { rate, .. }] => (*rate, point.name()),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        rate("profile:hz:99"),
        (ProfileRate::Hz(99), "profile:hz:99".to_string())
    );
    assert_eq!(
        rate("profile:99hz"),
        (ProfileRate::Hz(99), "profile:hz:99".to_string())
    );
    assert_eq!(
        rate("profile:ms:10"),
        (ProfileRate::Period(10_000_000), "profile:ms:10".to_string())
    );
    assert_eq!(
        rate("profile:us:1500"),
        (
            ProfileRate::Period(1_500_000),
            "profile:us:1500".to_string()
        )
    );
    assert_eq!(rate("profile:2s").1, "profile:s:2");
    for (text, message) in [
        (
            "profile:hz:5000",
            "a profile probe can fire 1 to 1000 times",
        ),
        ("profile:hz:0", "a profile probe can fire 1 to 1000 times"),
        (
            "profile:us:10",
            "a profile probe's period must be between 1ms and 1h",
        ),
        ("profile:m:1", "unknown profile unit `m`"),
        ("profile", "`profile` isn't a valid profile probe"),
    ] {
        let err = check_err(&format!("{text} {{ @ = count(); }}"));
        assert_eq!(err.code, Code::InvalidProbe, "{text}");
        assert!(err.message.starts_with(message), "{text}: {}", err.message);
    }
    let err = check_err("profile:hz:99 { @[args.x] = count(); }");
    assert!(err.message.contains("no arguments"), "{}", err.message);
    let err = check_err("BEGIN { printf(\"%d\\n\", cpu); }");
    assert_eq!(err.code, Code::Unsupported, "{}", err.message);
}

#[test]
fn explains_struct_access_errors() {
    for (text, code, message) in [
        (
            "args.file->f_path",
            Code::TypeMismatch,
            "this is `struct path`; pick a member, as in `.mnt`",
        ),
        (
            "args.file->nope",
            Code::UnknownName,
            "`struct file` has no member `nope`",
        ),
        (
            "args.file->f_path->dentry",
            Code::TypeMismatch,
            "`->` needs a pointer, but this is `struct path`; use `.`",
        ),
        (
            "args.count.x",
            Code::TypeMismatch,
            "this is `size_t`, which has no members",
        ),
        (
            "args.file->f_op->read",
            Code::TypeMismatch,
            "`struct file_operations` isn't defined in this kernel's BTF",
        ),
        (
            "str(args.file->f_flags)",
            Code::TypeMismatch,
            "`str()` needs a pointer, but this is `int`",
        ),
        ("args->file", Code::TypeMismatch, "`args` isn't a pointer"),
    ] {
        let err = check_err(&format!("kprobe:vfs_read {{ @[{text}] = count(); }}"));
        assert_eq!(err.code, code, "{text}: {}", err.message);
        assert!(err.message.starts_with(message), "{text}: {}", err.message);
    }
    let err = check_err("tracepoint:sched:sched_switch { @[args.prev_pid.x] = count(); }");
    assert_eq!(err.code, Code::Unsupported);
    assert!(
        err.message.contains("has no kernel type"),
        "{}",
        err.message
    );
    let err = check_err("kprobe:vfs_read { @[args.file->nope] = count(); }");
    assert!(
        err.notes[0].starts_with("its members are f_flags, f_path, f_inode"),
        "{:?}",
        err.notes
    );
}

#[test]
fn expands_kernel_function_wildcards() {
    let script = check_ok("kprobe:vfs_* { @[probe, args.count] = count(); }");
    let names: Vec<String> = script
        .blocks
        .iter()
        .flat_map(|b| &b.attach)
        .map(AttachPoint::name)
        .collect();
    assert_eq!(names, ["kprobe:vfs_read", "kprobe:vfs_write"]);
    // The use of `probe` split the block in two.
    assert_eq!(script.blocks.len(), 2);
    assert_eq!(
        first_key(&script).kind,
        TypedExprKind::Str(b"kprobe:vfs_read".to_vec())
    );
}

#[test]
fn warns_when_kernel_functions_cant_be_checked() {
    let mut target = FakeTarget::new();
    target.unknown = true;
    let checked = check_with("kprobe:vfs_read { @ = count(); }", &target).unwrap();
    assert_eq!(checked.warnings[0].code, Code::ProbeUnverified);
    let err = check_with("kprobe:vfs_* { @ = count(); }", &target).unwrap_err();
    assert_eq!(err.code, Code::ProbeUnverified);
}

#[test]
fn checks_the_milestone_one_script() {
    let script = check_ok(&format!("{SYS_ENTER} /pid != 0/ {{ @[comm] = count(); }}"));
    assert_eq!(
        script.maps,
        [MapInfo {
            name: None,
            key: vec![Type::Str { len: COMM_LEN }],
            value: MapValue::Count,
            span: Span::new(47, 54),
            deleted: false,
            declared: None,
        }]
    );
    let block = &script.blocks[0];
    assert_eq!(
        block.attach,
        [AttachPoint::Tracepoint {
            category: "raw_syscalls".to_string(),
            name: "sys_enter".to_string(),
            span: Span::new(0, 33),
        }]
    );
    let predicate = block.predicate.as_ref().unwrap();
    let TypedExprKind::Binary { op, lhs, rhs } = &predicate.kind else {
        panic!("{predicate:?}");
    };
    assert_eq!(*op, BinaryOp::Ne);
    assert_eq!(lhs.kind, TypedExprKind::Builtin(Builtin::Pid));
    assert_eq!(rhs.kind, TypedExprKind::Int(0));
    let [TypedStmt::Update { map, keys, .. }] = block.stmts.as_slice() else {
        panic!("{:?}", block.stmts);
    };
    assert_eq!(*map, MapId(0));
    assert_eq!(keys[0].kind, TypedExprKind::Builtin(Builtin::Comm));
}

#[test]
fn shares_maps_between_statements_and_blocks() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @a[pid] = count(); @b = count(); }}\n\
             tracepoint:sched:sched_switch {{ @a[tid + 1] = count(); }}"
    ));
    let names: Vec<_> = script.maps.iter().map(MapInfo::display_name).collect();
    assert_eq!(names, ["@a", "@b"]);
    assert_eq!(script.maps[1].key, []);
    let TypedStmt::Update { map, .. } = &script.blocks[1].stmts[0] else {
        panic!()
    };
    assert_eq!(*map, MapId(0));
}

#[test]
fn widens_string_keys_to_their_longest_use() {
    let script = check_ok(
        "tracepoint:syscalls:sys_enter_execve { @a[comm] = count();
         if (has_key(@a[\"sh\"])) { @b[\"x\"] = count(); }
         @b[str(args.filename)] = count(); }",
    );
    assert_eq!(script.maps[0].key, [Type::Str { len: COMM_LEN }]);
    assert_eq!(
        script.maps[1].key,
        [Type::Str {
            len: DEFAULT_STR_LEN
        }]
    );
}

#[test]
fn reports_map_key_mismatches() {
    let err = check_err(&format!(
        "{SYS_ENTER} {{ @a[pid] = count();\n@a[comm, pid] = count(); }}"
    ));
    assert_eq!(err.code, Code::MapKeyMismatch);
    assert_eq!(err.message, "`@a` is used with a different key than before");
    assert_eq!(
        err.notes,
        [
            "here the key is (a string of up to 16 bytes, an integer), but on line 1 it is an integer"
        ]
    );
}

#[test]
fn looks_up_every_probe_in_the_target() {
    let target = FakeTarget::new();
    check_with(
        &format!("{SYS_ENTER}, tracepoint:sched:sched_switch {{ }}"),
        &target,
    )
    .unwrap();
    assert_eq!(
        *target.lookups.borrow(),
        ["raw_syscalls:sys_enter", "sched:sched_switch"]
    );

    let err = check_err("tracepoint:raw_syscalls:sys_entr { }");
    assert_eq!(err.code, Code::ProbeNotFound);
    assert_eq!(
        err.message,
        "tracepoint `raw_syscalls:sys_entr` doesn't exist on this host"
    );
}

#[test]
fn warns_when_a_probe_cant_be_checked() {
    let target = FakeTarget {
        unknown: true,
        ..FakeTarget::new()
    };
    let checked = check_with(&format!("{SYS_ENTER} {{ }}"), &target).unwrap();
    let [warning] = checked.warnings.as_slice() else {
        panic!("{:?}", checked.warnings);
    };
    assert_eq!(warning.code, Code::ProbeUnverified);
    assert_eq!(
        warning.severity,
        crate::syntax::diagnostic::Severity::Warning
    );
}

fn attached(script: &TypedScript) -> Vec<String> {
    script.blocks[0]
        .attach
        .iter()
        .map(|a| a.name().trim_start_matches("tracepoint:").to_string())
        .collect()
}

#[test]
fn expands_wildcard_probes() {
    let script = check_ok("tracepoint:sched:* { @[comm] = count(); }");
    assert_eq!(
        attached(&script),
        [
            "sched:sched_process_exec",
            "sched:sched_switch",
            "sched:sched_wakeup"
        ]
    );
    // A tracepoint named twice is attached once.
    let script =
        check_ok("tracepoint:sched:sched_switch, tracepoint:sched:sched_s* { @[comm] = count(); }");
    assert_eq!(attached(&script), ["sched:sched_switch"]);
    // This argument is at the same place in every match.
    let script = check_ok("tracepoint:s*:sys_enter_open* { @[args.dfd] = count(); }");
    assert_eq!(attached(&script), ["syscalls:sys_enter_openat"]);
}

#[test]
fn names_the_probe_that_fired() {
    let script = check_ok(
        r#"tracepoint:sched:sched_s*, tracepoint:sched:sched_wakeup { @[probe] = count(); }
               tracepoint:raw_syscalls:sys_enter /probe != "x"/ { @[probe] = count(); }
               BEGIN { printf("%s\n", probe); }"#,
    );
    let probes: Vec<_> = script
        .blocks
        .iter()
        .map(|block| {
            let attach = block.attach.len();
            let name = match &block.stmts[0] {
                TypedStmt::Update { keys, .. } => &keys[0],
                TypedStmt::Printf { args, .. } => &args[0],
                other => panic!("{other:?}"),
            };
            let TypedExprKind::Str(bytes) = &name.kind else {
                panic!("{name:?}");
            };
            assert_eq!(name.ty, Type::Str { len: PROBE_LEN });
            (attach, String::from_utf8(bytes.clone()).unwrap())
        })
        .collect();
    assert_eq!(
        probes,
        [
            (1, "tracepoint:sched:sched_switch".to_string()),
            (1, "tracepoint:sched:sched_wakeup".to_string()),
            (1, "tracepoint:raw_syscalls:sys_enter".to_string()),
            (0, "BEGIN".to_string()),
        ]
    );
    // There is one map, and every block uses the same type of key.
    assert_eq!(script.maps.len(), 1);
    // `probe` in the predicate was replaced too.
    let Some(predicate) = &script.blocks[2].predicate else {
        panic!()
    };
    let TypedExprKind::Binary { lhs, .. } = &predicate.kind else {
        panic!("{predicate:?}")
    };
    assert_eq!(
        lhs.kind,
        TypedExprKind::Str(b"tracepoint:raw_syscalls:sys_enter".to_vec())
    );
    // A block that doesn't use `probe` isn't split.
    let script = check_ok("tracepoint:sched:* { @[comm] = count(); }");
    assert_eq!(script.blocks.len(), 1);
}

#[test]
fn limits_the_probes_a_script_attaches() {
    let text =
        "tracepoint:raw_syscalls:sys_enter { @a = count(); } tracepoint:sched:* { @b = count(); }";
    let script = check_ok(text);
    assert!(check_probe_limit(&script, 4).is_ok());
    let err = check_probe_limit(&script, 3).unwrap_err();
    assert_eq!(err.code, Code::TooManyProbes);
    assert_eq!(
        err.message,
        "the script attaches to 4 probes, over the limit of 3; this matches 3"
    );
    // The error points at the wildcard.
    assert_eq!(
        err.span.start as usize,
        text.find("tracepoint:sched").unwrap()
    );
}

#[test]
fn reports_wildcards_that_cant_be_expanded() {
    let err = check_err("tracepoint:nope:* { }");
    assert_eq!(err.code, Code::ProbeNotFound);
    let target = FakeTarget {
        unknown: true,
        ..FakeTarget::new()
    };
    let err = check_with("tracepoint:sched:* { }", &target).unwrap_err();
    assert_eq!(err.code, Code::ProbeUnverified);
    // Some of the matches don't have this argument, or have it in a different
    // place.
    let err = check_err("tracepoint:sched:* { @[args.pid] = count(); }");
    assert_eq!(err.code, Code::UnknownName);
    assert!(err.message.contains("sched_switch"), "{}", err.message);
    let err = check_err(
        "tracepoint:sched:sched_process_exec, tracepoint:sched:sched_wakeup { @[args.pid] = count(); }",
    );
    assert_eq!(err.code, Code::TypeMismatch);
    assert_eq!(
        err.notes,
        [
            "it is `pid_t` at offset 12 in `sched:sched_process_exec`, but `pid_t` at offset 24 in `sched:sched_wakeup`"
        ]
    );
}

#[test]
fn rejects_bad_probes_before_touching_the_target() {
    let target = FakeTarget::new();
    for (text, code) in [
        ("tracepoint:..:x { }", Code::InvalidProbe),
        ("tracepoint:a:b:c { }", Code::InvalidProbe),
        ("tracepoint:raw_syscalls { }", Code::InvalidProbe),
        ("iter:nope { }", Code::InvalidProbe),
        ("iter { }", Code::InvalidProbe),
        ("it:task:1 { }", Code::InvalidProbe),
        ("rawtracepoint:sched:sched_switch { }", Code::InvalidProbe),
        ("rt:a-b { }", Code::InvalidProbe),
        ("i:s:0 { }", Code::InvalidProbe),
        ("interval:s:0 { }", Code::InvalidProbe),
        ("interval:h:1 { }", Code::InvalidProbe),
        ("interval:5ms { }", Code::InvalidProbe),
        ("interval:s { }", Code::InvalidProbe),
        ("interval:s:x { }", Code::InvalidProbe),
        ("interval:s:86401 { }", Code::InvalidProbe),
        ("interval:s:1, tracepoint:a:b { }", Code::InvalidProbe),
        ("interval:s:1 /1/ { }", Code::InvalidProbe),
        ("tracepint:a:b { }", Code::InvalidProbe),
    ] {
        let err = check_with(text, &target).expect_err(text);
        assert_eq!(err.code, code, "{text}");
    }
    assert!(target.lookups.borrow().is_empty());
}

#[test]
fn types_predicates() {
    check_ok(&format!(
        "{SYS_ENTER} /pid > 100 && !(tid == 3) || -1 / 2/ {{ }}"
    ));
    let err = check_err(&format!("{SYS_ENTER} /comm/ {{ }}"));
    assert_eq!(err.code, Code::TypeMismatch);
    assert_eq!(
        err.message,
        "a predicate must be an integer, but this is a string of up to 16 bytes"
    );
    let err = check_err(&format!("{SYS_ENTER} /comm == 1/ {{ }}"));
    assert_eq!(
        err.message,
        "`==` can't compare a string of up to 16 bytes with an integer"
    );
}

// Returns the type of a predicate, which is a single expression.
fn predicate_type(predicate: &str) -> Type {
    let script = check_ok(&format!("{SYS_ENTER} /{predicate}/ {{ }}"));
    script.blocks[0].predicate.as_ref().unwrap().ty
}

#[test]
fn tracks_signedness() {
    for (expr, ty) in [
        ("1", Type::I64),
        ("9223372036854775807", Type::I64),
        ("9223372036854775808", Type::U64),
        ("pid", Type::U64),
        ("pid + tid", Type::U64),
        // The result is signed if either side is.
        ("pid + 1", Type::I64),
        ("pid / -2", Type::I64),
        ("-pid", Type::I64),
        ("~pid", Type::U64),
        ("~1", Type::I64),
        // For shifts, only the left side matters.
        ("pid >> 1", Type::U64),
        ("1 << pid", Type::I64),
        // Comparisons and logical operators give 0 or 1.
        ("pid < tid", Type::I64),
        ("!pid", Type::I64),
        ("pid && tid", Type::I64),
    ] {
        assert_eq!(predicate_type(expr), ty, "{expr}");
    }
    assert!(operation_is_signed(BinaryOp::Lt, Type::U64, Type::I64));
    assert!(!operation_is_signed(BinaryOp::Lt, Type::U64, Type::U64));
    assert!(!operation_is_signed(BinaryOp::Shr, Type::U64, Type::I64));
}

#[test]
fn map_keys_become_signed_if_any_use_is() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @[pid, comm] = count(); @[-1, comm] = count(); }}"
    ));
    assert_eq!(script.maps[0].key, [Type::I64, Type::Str { len: COMM_LEN }]);
    let err = check_err(&format!(
        "{SYS_ENTER} {{ @[pid] = count(); @[comm] = count(); }}"
    ));
    assert_eq!(err.code, Code::MapKeyMismatch);
}

#[test]
fn prints_a_value_through_the_format_its_type_needs() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ print(pid); print(-1); print(comm); print((1, \"a\")); print(buf(args.args)); @x = 1; print(@x); }}"
    ));
    let texts: Vec<_> = script.formats.iter().map(|f| f.text.as_str()).collect();
    assert_eq!(texts, ["%u\n", "%d\n", "%s\n", "%s\n", "%r\n"]);
    assert!(
        matches!(script.blocks[0].stmts.last(), Some(TypedStmt::Print { .. })),
        "a whole map is still printed as a map"
    );
    let err = check_err(&format!("{SYS_ENTER} {{ print(kstack); }}"));
    assert!(err.message.contains("can only be a map key"), "{err:?}");
}

#[test]
fn shows_an_enum_by_name_with_s() {
    let script = check_ok(
        "kprobe:set_state { printf(\"%s %d\\n\", args.to, args.to); print(args.to); @[args.to] = count(); }",
    );
    let named = Type::Formatted(Formatted::Enum { names: 0 });
    assert_eq!(script.formats[0].args, [named, Type::U64]);
    assert_eq!(
        script.formats[1].args,
        [named],
        "print() shows the name too"
    );
    assert_eq!(
        script.enums,
        [vec![
            (1, "STATE_ON".to_string()),
            (2, "STATE_OFF".to_string())
        ]],
        "kept once"
    );
    assert_eq!(script.maps[0].key, [Type::U64], "a map key stays a number");
}

#[test]
fn checks_printf_formats_and_arguments() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ printf(\"%s %d\\n\", comm, pid); printf(\"hi\"); exit(); }}"
    ));
    assert_eq!(
        script.formats,
        [
            FormatInfo {
                text: "%s %d\n".to_string(),
                args: vec![Type::Str { len: COMM_LEN }, Type::U64],
                report: None,
            },
            FormatInfo {
                text: "hi".to_string(),
                args: vec![],
                report: None,
            },
        ]
    );
    assert!(matches!(script.blocks[0].stmts[2], TypedStmt::Exit { .. }));
    for (body, code, message) in [
        ("printf()", Code::WrongArgCount, "needs a format string"),
        (
            "printf(pid)",
            Code::InvalidFormat,
            "must be a string literal",
        ),
        (
            "printf(\"%q\")",
            Code::InvalidFormat,
            "unknown conversion `%q`",
        ),
        (
            "printf(\"%d %d\", pid)",
            Code::WrongArgCount,
            "the format has 2 conversions, but 1 argument follows",
        ),
        (
            "printf(\"x\", pid, tid)",
            Code::WrongArgCount,
            "the format has 0 conversions, but 2 arguments follow",
        ),
        (
            "printf(\"%d\", comm)",
            Code::TypeMismatch,
            "needs an integer",
        ),
        ("printf(\"%s\", pid)", Code::TypeMismatch, "needs a string"),
        (
            "exit(1)",
            Code::WrongArgCount,
            "`exit()` takes no arguments",
        ),
        ("pid", Code::Unsupported, "this statement does nothing"),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
        assert_eq!(err.code, code, "{body}");
        assert!(err.message.contains(message), "{body}: {}", err.message);
    }
    let many = vec!["pid"; MAX_PRINTF_ARGS + 1].join(", ");
    let format = "%d".repeat(MAX_PRINTF_ARGS + 1);
    let err = check_err(&format!("{SYS_ENTER} {{ printf(\"{format}\", {many}); }}"));
    assert!(err.message.contains("at most 16"), "{}", err.message);
}

#[test]
fn warns_about_statements_after_exit() {
    let text = format!("{SYS_ENTER} {{ exit(); @a = count(); @b = count(); }}");
    let checked = check_with(&text, &FakeTarget::new()).unwrap();
    let [warning] = &checked.warnings[..] else {
        panic!("{:?}", checked.warnings)
    };
    assert_eq!(warning.code, Code::UnreachableCode);
    assert_eq!(&text[warning.span.range()], "@a = count(); @b = count()");
}

// These are the same expressions as in the root test
// `computes_integers_in_the_kernel` in runtime.rs, which shows that userspace
// and the kernel give the same results.
#[test]
fn evaluates_like_the_kernel() {
    for (expr, expected) in [
        ("-7 / 2", -3),
        ("-7 % 2", -1),
        ("7 / -2", -3),
        ("7 % -2", 1),
        ("-7 / -2", 3),
        ("-7 % -2", -1),
        ("-7 / 0", 0),
        ("-7 % 0", -7),
        ("(-9223372036854775807 - 1) / -1", i64::MIN),
        ("-8 >> 1", -4),
        ("-1 < 1", 1),
        ("-1 >= 0", 0),
        ("~0 / 2", 0),
        ("18446744073709551615 / 18446744073709551615", 1),
        ("18446744073709551615 > 1 + 0", 0),
        ("1 << 65", 2),
        ("0 && 1 / 0", 0),
        ("2 || 0", 1),
        ("!5 + !0", 1),
    ] {
        let script = check_ok(&format!("BEGIN {{ printf(\"%d\", {expr}); }}"));
        let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[0] else {
            panic!()
        };
        assert_eq!(evaluate(&args[0], &[]) as i64, expected, "{expr}");
    }
}

#[test]
fn checks_begin_and_end_blocks() {
    let script = check_ok(&format!(
        "END {{ print(@n); clear(@n); exit(); }} BEGIN {{ printf(\"hi\\n\"); }} {SYS_ENTER} {{ @n = count(); }}"
    ));
    let kinds: Vec<_> = script.blocks.iter().map(|b| b.kind).collect();
    assert_eq!(kinds, [BlockKind::End, BlockKind::Begin, BlockKind::Probe]);
    assert_eq!(
        script.blocks[0].stmts[..2],
        [
            TypedStmt::Print {
                map: MapId(0),
                top: None,
                span: Span::new(6, 15)
            },
            TypedStmt::Clear {
                map: MapId(0),
                keep: Keep::Nothing,
                span: Span::new(17, 26)
            },
        ]
    );
    for (text, code, message) in [
        (
            "BEGIN { printf(\"%d\", pid); }",
            Code::Unsupported,
            "BEGIN, END and interval blocks don't have it",
        ),
        (
            "BEGIN { @x = count(); }",
            Code::Unsupported,
            "only be updated in kernel probes",
        ),
        (
            "BEGIN { print(@nope); }",
            Code::UnknownName,
            "unknown map `@nope`",
        ),
        ("BEGIN { print(1, 2); }", Code::TypeMismatch, "takes a map"),
        ("BEGIN { clear(); }", Code::WrongArgCount, "takes one map"),
        (
            "BEGIN, END { }",
            Code::InvalidProbe,
            "must be the only probe",
        ),
        (
            &format!("{SYS_ENTER}, BEGIN {{ }}"),
            Code::InvalidProbe,
            "must be the only probe",
        ),
        (
            "BEGIN /1/ { }",
            Code::InvalidProbe,
            "can't have a predicate",
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}");
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

// Returns the key types of the first map, for a script with one statement.
fn key_types(text: &str) -> Vec<Type> {
    check_ok(text).maps[0].key.clone()
}

#[test]
fn types_tracepoint_arguments() {
    assert_eq!(
        key_types("tracepoint:sched:sched_switch { @[args.prev_pid, args.next_comm] = count(); }"),
        [Type::I64, Type::Str { len: 16 }]
    );
    // The `int` argument of a system call is signed, even though its format
    // says signed:0.
    let script = check_ok(
        "tracepoint:syscalls:sys_enter_openat /args.dfd < 0/ { @a[str(args.filename)] = count(); @b[str(args.filename, 8)] = count(); }",
    );
    let predicate = script.blocks[0].predicate.as_ref().unwrap();
    let TypedExprKind::Binary { lhs, .. } = &predicate.kind else {
        panic!()
    };
    assert_eq!(
        lhs.kind,
        TypedExprKind::Arg {
            offset: 16,
            size: 4
        }
    );
    assert_eq!(lhs.ty, Type::I64);
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    assert_eq!(
        keys[0].ty,
        Type::Str {
            len: DEFAULT_STR_LEN
        }
    );
    assert!(matches!(
        keys[0].kind,
        TypedExprKind::ReadStr { user: true, .. }
    ));
}

#[test]
fn explains_bad_arguments() {
    for (text, code, message) in [
        (
            "tracepoint:sched:sched_switch { @[args.nope] = count(); }",
            Code::UnknownName,
            "tracepoint `sched:sched_switch` has no argument `nope`",
        ),
        (
            "tracepoint:raw_syscalls:sys_enter { @[args.args] = count(); }",
            Code::TypeMismatch,
            "index it, as in `args.args[0]`",
        ),
        (
            "tracepoint:sched:sched_switch { @[args] = count(); }",
            Code::TypeMismatch,
            "`args` needs a field",
        ),
        (
            "tracepoint:sched:sched_switch { @[comm.x] = count(); }",
            Code::Unsupported,
            "`comm` has no kernel type",
        ),
        (
            "BEGIN { printf(\"%d\", args.x); }",
            Code::Unsupported,
            "BEGIN, END and interval blocks don't have it",
        ),
        (
            "tracepoint:sched:sched_switch, tracepoint:sched:sched_process_exec { @[args.prev_pid] = count(); }",
            Code::UnknownName,
            "`sched:sched_process_exec` has no argument `prev_pid`",
        ),
        (
            "tracepoint:sched:sched_switch { @[str(args.prev_pid)] = count(); }",
            Code::TypeMismatch,
            "`str()` needs a pointer, but `args.prev_pid` is `pid_t`",
        ),
        (
            "tracepoint:sched:sched_switch { @[str(pid)] = count(); }",
            Code::Unsupported,
            "only reads pointer arguments",
        ),
        (
            "tracepoint:syscalls:sys_enter_openat { @[str(args.filename, 0)] = count(); }",
            Code::TypeMismatch,
            "a number from 1 to 256",
        ),
        (
            "tracepoint:sched:sched_switch /args.next_comm/ { }",
            Code::TypeMismatch,
            "must be an integer",
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}");
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    let err = check_err("tracepoint:sched:sched_switch { @[args.nope] = count(); }");
    assert_eq!(
        err.notes,
        ["its arguments are prev_comm, prev_pid, next_comm, next_pid"]
    );
    let target = FakeTarget {
        unknown: true,
        ..FakeTarget::new()
    };
    let err = check_with(
        "tracepoint:sched:sched_switch { @[args.next_pid] = count(); }",
        &target,
    )
    .unwrap_err();
    assert_eq!(
        err.message,
        "can't read the arguments of tracepoint `sched:sched_switch`: permission denied"
    );
}

#[test]
fn checks_aggregates() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @s = sum(pid); @s = sum(-1); @m[comm] = min(args.id); @x = max(pid); @a = avg(tid); }}"
    ));
    let values: Vec<_> = script.maps.iter().map(|m| m.value).collect();
    assert_eq!(
        values,
        [
            // The result is signed if any use is, as for keys.
            MapValue::Sum { signed: true },
            MapValue::Min { signed: true },
            MapValue::Max { signed: false },
            MapValue::Avg { signed: false },
        ]
    );
    assert_eq!(values[0].name(), "sum(int)");
    assert_eq!(MapValue::Count.name(), "count()");
    for (body, code, message) in [
        (
            "@x = count(); @x = sum(1)",
            Code::MapValueMismatch,
            "`@x` holds `count()` values, so it can't take `sum()` here",
        ),
        (
            "@x = sum()",
            Code::WrongArgCount,
            "`sum()` takes one integer",
        ),
        (
            "@x = min(1, 2)",
            Code::WrongArgCount,
            "`min()` takes one integer",
        ),
        (
            "@x = count(1)",
            Code::WrongArgCount,
            "`count()` takes no arguments",
        ),
        (
            "@x = avg(comm)",
            Code::TypeMismatch,
            "the argument of `avg()` must be an integer",
        ),
        (
            "@x = printf(\"x\")",
            Code::TypeMismatch,
            "`printf()` gives no value",
        ),
        (
            "@[sum(1)] = count()",
            Code::Unsupported,
            "`sum()` can only be assigned to a map",
        ),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
        assert_eq!(err.code, code, "{body}");
        assert!(err.message.contains(message), "{body}: {}", err.message);
    }
}

#[test]
fn checks_scratch_variables() {
    const OPENAT: &str = "tracepoint:syscalls:sys_enter_openat";
    let script = check_ok(&format!(
        "{OPENAT} {{ $x = pid; $x += 1; $s = str(args.filename); $s = comm; @[$x, $s] = count(); }}"
    ));
    let block = &script.blocks[0];
    // `$s` has enough space for its longest string.
    assert_eq!(block.vars, [8, 64]);
    assert_eq!(script.maps[0].key, [Type::I64, Type::Str { len: 16 }]);
    let [
        TypedStmt::Let { var: 0, .. },
        TypedStmt::Let { var: 0, value, .. },
        ..,
    ] = block.stmts.as_slice()
    else {
        panic!("{:?}", block.stmts);
    };
    // `$x += 1` reads `$x`.
    let TypedExprKind::Binary {
        op: BinaryOp::Add,
        lhs,
        ..
    } = &value.kind
    else {
        panic!("{value:?}")
    };
    assert_eq!(lhs.kind, TypedExprKind::Var(0));

    for (body, code, message) in [
        (
            "@[$y] = count()",
            Code::UnsetVariable,
            "`$y` is used before it is set",
        ),
        (
            "@[$y] = count(); $y = 1",
            Code::UnsetVariable,
            "`$y` is used before it is set",
        ),
        (
            "$x = 1; $x = comm",
            Code::TypeMismatch,
            "`$x` holds an integer, so it can't be set to",
        ),
        ("$s = comm; $s += 1", Code::TypeMismatch, ""),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
        assert_eq!(err.code, code, "{body}");
        assert!(err.message.contains(message), "{body}: {}", err.message);
    }

    // Each block has its own variables. They aren't set yet in the predicate,
    // which runs first.
    let err = check_err(&format!(
        "{SYS_ENTER} {{ $x = 1; }} {SYS_ENTER} {{ @[$x] = count(); }}"
    ));
    assert_eq!(err.code, Code::UnsetVariable);
    let err = check_err(&format!("{SYS_ENTER} /$x/ {{ $x = 1; }}"));
    assert_eq!(err.code, Code::UnsetVariable);

    let many: String = (0..17)
        .map(|i| format!("$s{i} = str(args.filename, 256); "))
        .collect();
    let err = check_err(&format!("{OPENAT} {{ {many} }}"));
    assert_eq!(err.code, Code::TooManyVariables);
    assert!(err.message.contains("4352 bytes"), "{}", err.message);

    // Userspace blocks can assign integers.
    let script = check_ok("BEGIN { $n = 6; $n *= 7; printf(\"%d\\n\", $n); }");
    let [
        TypedStmt::Let { .. },
        TypedStmt::Let { value, .. },
        TypedStmt::Printf { args, .. },
    ] = script.blocks[0].stmts.as_slice()
    else {
        panic!()
    };
    let mut vars = vec![Value::Int(6)];
    vars[0] = Value::Int(evaluate(value, &vars) as i64);
    assert_eq!(evaluate(&args[0], &vars), 42);

    // The bitwise operators work too.
    let script = check_ok(
        "BEGIN { $n = 6; $n <<= 4; $n >>= 1; $n |= 1; $n &= 0x31; $n ^= 2; printf(\"%d\\n\", $n); }",
    );
    let mut vars = vec![Value::Int(6)];
    for stmt in &script.blocks[0].stmts[1..6] {
        let TypedStmt::Let { value, .. } = stmt else {
            panic!("{stmt:?}")
        };
        vars[0] = Value::Int(evaluate(value, &vars) as i64);
    }
    assert_eq!(vars[0], Value::Int(((6 << 4 >> 1) | 1) & 0x31 ^ 2));
}

#[test]
fn prints_and_clears_from_probes() {
    let script = check_ok(&format!(
        "pair x[tid] = kprobe:vfs_read -> kretprobe:vfs_read {SYS_ENTER} {{ @n = count(); print(@n, 3); clear(@n); print(open(x)); }}"
    ));
    let stmts = &script.blocks[2].stmts;
    assert!(
        matches!(stmts[1], TypedStmt::Print { top: Some(3), .. }),
        "{stmts:?}"
    );
    assert!(matches!(
        stmts[2],
        TypedStmt::Clear {
            keep: Keep::Nothing,
            ..
        }
    ));
    assert!(matches!(stmts[3], TypedStmt::PrintOpen { pair: 0, .. }));
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @n[pid] = count(); zero(@n); trunc(@n, 5); trunc(@n); }}"
    ));
    let stmts = &script.blocks[0].stmts;
    assert!(matches!(
        stmts[1],
        TypedStmt::Clear {
            keep: Keep::Keys,
            ..
        }
    ));
    assert!(matches!(
        stmts[2],
        TypedStmt::Clear {
            keep: Keep::Largest(5),
            ..
        }
    ));
    assert!(matches!(
        stmts[3],
        TypedStmt::Clear {
            keep: Keep::Nothing,
            ..
        }
    ));
    let script = check_ok(
        "END { normalize(@n, 1024); } kprobe:vfs_read { @n = sum(args.count); normalize(@n, 2); }",
    );
    assert!(matches!(
        script.blocks[0].stmts[0],
        TypedStmt::Normalize { by: 1024, .. }
    ));
    assert!(matches!(
        script.blocks[1].stmts[1],
        TypedStmt::Normalize { by: 2, .. }
    ));
    for (text, message) in [
        ("zero(@n, 2)", "takes one map"),
        ("trunc(@n, 0)", "must be a constant above 0"),
        ("trunc(@n, 1, 2)", "`trunc()` takes a map"),
        ("zero(@n[1])", "whole map"),
        (
            "normalize(@n)",
            "`normalize()` takes a map and what to divide",
        ),
        ("normalize(@n, 0)", "must be a constant above 0"),
        (
            "@h = hist(1); normalize(@h, 2)",
            "histogram, whose counts can't be divided",
        ),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ @n[pid] = count(); {text}; }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_printa() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @n[comm, pid] = count(); @s[1] = sum(-1); }} END {{ printa(\"%-16s %@8d %d\\n\", @n); printa(\"%d %d\\n\", @s); }}"
    ));
    let stmts = &script.blocks[1].stmts;
    let TypedStmt::Printa {
        format,
        value_at: 1,
        ..
    } = stmts[0]
    else {
        panic!("{stmts:?}")
    };
    assert_eq!(
        script.formats[format].args,
        [Type::Str { len: COMM_LEN }, Type::U64, Type::U64]
    );
    // Without `%@`, the value comes last.
    let TypedStmt::Printa {
        format,
        value_at: 1,
        ..
    } = stmts[1]
    else {
        panic!("{stmts:?}")
    };
    assert_eq!(script.formats[format].args, [Type::I64, Type::I64]);
    for (text, message) in [
        (
            "printa(\"%d\", @n)",
            "the format has 1 conversion, but `@n` has 2 key parts and a value",
        ),
        (
            "printa(\"%d %s %d\", @n)",
            "conversion 1 needs an integer, but key part 1 is a string",
        ),
        (
            "printa(\"%s %d %@s\", @n)",
            "conversion 3 needs a string, but the value is",
        ),
        ("printa(\"%@s %@d %d\", @n)", "only one conversion"),
        ("printa(\"%d\", @h)", "holds hist(int)"),
        ("printa(\"%d\", @x)", "unknown map"),
        ("printa(@n)", "takes a format and a map"),
        ("printf(\"%@d\", 1)", "`printf()` can't use it"),
    ] {
        let err = check_err(&format!(
            "{SYS_ENTER} {{ @n[comm, pid] = count(); @h = hist(1); }} END {{ {text}; }}"
        ));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_delete() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @[tid, comm] = sum(1); delete(@[tid - 1, comm]); }}"
    ));
    let TypedStmt::Delete { map, keys, .. } = &script.blocks[0].stmts[1] else {
        panic!("{:?}", script.blocks[0].stmts)
    };
    assert_eq!(map.0, 0);
    assert_eq!(keys.len(), 2);
    // `tid - 1` is signed, so the key becomes signed, as for an update.
    assert_eq!(script.maps[0].key[0], Type::I64);
    // Maps without keys and histograms can also be deleted from.
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @x = count(); @h[pid] = hist(1); @l = lhist(1, 0, 10, 1); delete(@x); delete(@h[1]); delete(@l); }}"
    ));
    assert!(script.maps.iter().all(|m| m.deleted));

    // A delete can come before the first assignment to the map, in the same
    // block or an earlier one. The types of its key are combined with those of
    // the map, as for any other use.
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ delete(@start[tid - 1]); }} {SYS_ENTER} {{ @start[tid] = nsecs; @n = count(); }}"
    ));
    let start = script
        .maps
        .iter()
        .find(|m| m.name.as_deref() == Some("start"))
        .unwrap();
    assert!(start.deleted);
    assert_eq!(start.key, vec![Type::I64]);
    assert_eq!(start.value, MapValue::Value { signed: false });
    let TypedStmt::Delete { map, keys, .. } = &script.blocks[0].stmts[0] else {
        panic!("{:?}", script.blocks[0].stmts)
    };
    assert_eq!(script.maps[map.0].name.as_deref(), Some("start"));
    assert_eq!(keys.len(), 1);
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ delete(self->x); self->x = comm; }}"
    ));
    assert_eq!(script.maps[0].value, MapValue::Str { len: 16 });

    for (body, code, message) in [
        ("delete(@x[1])", Code::UnknownName, "unknown map `@x`"),
        (
            "delete(@x); @x[1] = count()",
            Code::MapKeyMismatch,
            "a different key",
        ),
        (
            "@x[1] = count(); delete(@x)",
            Code::MapKeyMismatch,
            "a different key",
        ),
        (
            "@x[1] = count(); delete(@x[comm])",
            Code::MapKeyMismatch,
            "a different key",
        ),
        ("delete(1)", Code::TypeMismatch, "takes a map entry"),
        ("delete()", Code::WrongArgCount, "takes one map entry"),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
        assert_eq!(err.code, code, "{body}");
        assert!(err.message.contains(message), "{body}: {}", err.message);
    }
    let err = check_err(&format!(
        "{SYS_ENTER} {{ @x[1] = count(); }} END {{ delete(@x[1]); }}"
    ));
    assert_eq!(err.code, Code::Unsupported);
}

#[test]
fn checks_interval_probes() {
    let script = check_ok(&format!(
        "interval:s:2 {{ print(@n); clear(@n); }} interval:250ms {{ $x = 1; printf(\"%d\\n\", $x); }} interval:ms:10 {{ exit(); }} {SYS_ENTER} {{ @n = count(); }}"
    ));
    let periods: Vec<_> = script
        .blocks
        .iter()
        .filter_map(|b| match b.kind {
            BlockKind::Interval { period } => Some(period),
            _ => None,
        })
        .collect();
    assert_eq!(
        periods,
        [
            Duration::from_secs(2),
            Duration::from_millis(250),
            Duration::from_millis(10)
        ]
    );
    // Like BEGIN and END, interval blocks have no event to describe.
    let err = check_err("interval:s:1 { printf(\"%d\", pid); }");
    assert!(
        err.message.contains("interval blocks don't have it"),
        "{}",
        err.message
    );
    let err = check_err("interval:s:1 { @x = count(); }");
    assert_eq!(err.code, Code::Unsupported);
    let err = check_err(&format!("{SYS_ENTER}, interval:s:1 {{ }}"));
    assert_eq!(err.code, Code::InvalidProbe);
    assert!(
        err.message.contains("only probe in its block"),
        "{}",
        err.message
    );
}

#[test]
fn compares_strings() {
    let script = check_ok(&format!(
        "{SYS_ENTER} /comm == \"bash\" || comm != \"sh\"/ {{ $s = \"x\"; @[\"key\", $s == comm] = count(); printf(\"%s\\n\", \"hi\"); }}"
    ));
    let block = &script.blocks[0];
    let Some(TypedExpr {
        kind: TypedExprKind::Binary { lhs, .. },
        ..
    }) = &block.predicate
    else {
        panic!()
    };
    let TypedExprKind::Binary {
        op: BinaryOp::Eq,
        rhs,
        ..
    } = &lhs.kind
    else {
        panic!("{lhs:?}")
    };
    assert_eq!(rhs.kind, TypedExprKind::Str(b"bash".to_vec()));
    // The length includes the NUL.
    assert_eq!(rhs.ty, Type::Str { len: 5 });
    assert_eq!(script.maps[0].key, [Type::Str { len: 4 }, Type::I64]);

    for (body, message) in [
        (
            "@[comm < \"a\"] = count()",
            "strings can only be compared with `==` and `!=`",
        ),
        (
            "@[comm == 1] = count()",
            "`==` can't compare a string of up to 16 bytes with an integer",
        ),
        (
            "@[1 != comm] = count()",
            "`!=` can't compare an integer with a string",
        ),
        (
            "@[comm + 1] = count()",
            "each side of `+` must be an integer",
        ),
        ("@[\"a\\0b\"] = count()", "strings can't contain"),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ {body}; }}"));
        assert_eq!(err.code, Code::TypeMismatch, "{body}");
        assert!(err.message.contains(message), "{body}: {}", err.message);
    }
    let long = "x".repeat(256);
    let err = check_err(&format!("{SYS_ENTER} {{ @[\"{long}\"] = count(); }}"));
    assert!(err.message.contains("257 bytes"), "{}", err.message);

    // Userspace blocks can compare literals, and variables that hold them.
    let script =
        check_ok("BEGIN { $s = \"abc\"; printf(\"%d %d %s\", $s == \"abc\", $s == \"ab\", $s); }");
    let [TypedStmt::Let { value, .. }, TypedStmt::Printf { args, .. }] =
        script.blocks[0].stmts.as_slice()
    else {
        panic!()
    };
    let vars = [Value::Str(evaluate_str(value, &[]).to_vec())];
    assert_eq!(evaluate(&args[0], &vars), 1);
    assert_eq!(evaluate(&args[1], &vars), 0);
    assert_eq!(*evaluate_str(&args[2], &vars), *b"abc");
}

#[test]
fn tells_unknown_names_from_later_features() {
    for (body, code, message) in [
        ("@[foo] = count()", Code::UnknownName, "unknown name `foo`"),
        (
            "@[f()] = count()",
            Code::UnknownFunction,
            "unknown function `f()`",
        ),
        (
            "@[delete(1)] = count()",
            Code::TypeMismatch,
            "`delete()` gives no value, so it must be a statement of its own",
        ),
        (
            "$x = count()",
            Code::Unsupported,
            "`count()` can only be assigned to a map, as in `@[comm] = count()`",
        ),
        (
            "@ += count()",
            Code::Unsupported,
            "compound assignment such as `+=` isn't supported yet",
        ),
        (
            "count()",
            Code::Unsupported,
            "`count()` can only be assigned to a map, as in `@[comm] = count()`",
        ),
        (
            "@[count()] = count()",
            Code::Unsupported,
            "`count()` can only be assigned to a map, as in `@[comm] = count()`",
        ),
        (
            "@ = count(1, 2)",
            Code::WrongArgCount,
            "`count()` takes no arguments",
        ),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ {body} }}"));
        assert_eq!((err.code, err.message.as_str()), (code, message), "{body}");
    }
}

#[test]
fn checks_conditionals() {
    let script = check_ok(
        "kprobe:vfs_read {
             if (pid > 1) { $x = 1; } else if (tid > 1) { $x = 2; } else { $x = 3; }
             @[$x, pid > 1 ? comm : \"none\", tid ? 1 : -1] = count();
         }",
    );
    assert!(matches!(script.blocks[0].stmts[0], TypedStmt::If { .. }));
    assert_eq!(
        script.maps[0].key,
        [Type::I64, Type::Str { len: 16 }, Type::I64]
    );
    // The variable is only set on one side.
    let err = check_err("kprobe:vfs_read { if (pid) { $x = 1; } @[$x] = count(); }");
    assert_eq!(err.code, Code::UnsetVariable);
    assert_eq!(err.message, "`$x` might not be set here");
    // That is fine if the other side always exits.
    check_ok("kprobe:vfs_read { if (pid) { $x = 1; } else { exit(); } @[$x] = count(); }");
    check_ok("kprobe:vfs_read { $x = 0; if (pid) { $x = 1; } @[$x] = count(); }");
    let err = check_err("kprobe:vfs_read { @[pid ? 1 : comm] = count(); }");
    assert_eq!(err.code, Code::TypeMismatch);
    assert!(
        err.message.starts_with("the two values of `?:`"),
        "{}",
        err.message
    );
    // Both sides exit, so what follows can't run.
    let warnings = check_with(
        "kprobe:vfs_read { if (pid) { exit(); } else { exit(); } @ = count(); }",
        &FakeTarget::new(),
    )
    .unwrap()
    .warnings;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].code, Code::UnreachableCode);
}

#[test]
fn checks_map_helpers() {
    let script = check_ok(
        "kprobe:vfs_read { @seen[tid] = count(); }
         kretprobe:vfs_read /has_key(@seen[tid])/ { @n = count(); }
         END { printf(\"%d\\n\", len(@seen)); }",
    );
    assert!(matches!(
        &script.blocks[1].predicate,
        Some(TypedExpr {
            kind: TypedExprKind::HasKey { .. },
            ..
        })
    ));
    for (text, message) in [
        (
            "kprobe:vfs_read { @a = count(); @b = has_key(@a); }",
            "needs a map with keys",
        ),
        (
            "kprobe:vfs_read { @b = has_key(@nope[1]); }",
            "unknown map `@nope`",
        ),
        (
            "kprobe:vfs_read { @h[1] = hist(2); @b = has_key(@h[1]); }",
            "histogram",
        ),
        (
            "kprobe:vfs_read { @a[1] = count(); @b = len(@a); }",
            "BEGIN, END and interval",
        ),
        (
            "kprobe:vfs_read { @a[1] = count(); } END { printf(\"%d\", len(@a[1])); }",
            "without a key",
        ),
    ] {
        let err = check_err(text);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_linear_histograms() {
    let script = check_ok("kprobe:vfs_read { @[comm] = lhist(pid % 100, 0, 100, 10); }");
    assert_eq!(
        script.maps[0].value,
        MapValue::Lhist {
            signed: true,
            min: 0,
            max: 100,
            step: 10
        }
    );
    assert_eq!(script.maps[0].value.name(), "lhist(int, 0, 100, 10)");
    for (text, message) in [
        ("@ = lhist(pid, 0, 10)", "takes a value, then"),
        ("@ = lhist(pid, 0, pid, 1)", "must be a constant"),
        ("@ = lhist(pid, 10, 10, 1)", "must be below"),
        ("@ = lhist(pid, 0, 10, 0)", "step must be above 0"),
        ("@ = lhist(pid, 0, 100000, 1)", "100000 buckets"),
        (
            "@ = lhist(pid, 0, 10, 1); @ = lhist(pid, 0, 20, 1)",
            "lhist",
        ),
    ] {
        let err = check_err(&format!("kprobe:vfs_read {{ {text}; }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_log_linear_histograms() {
    let script = check_ok("kprobe:vfs_read { @[comm] = llhist(args.count, 10, 1, 4, 10); }");
    assert_eq!(
        script.maps[0].value,
        MapValue::Llhist {
            signed: false,
            log: LogLinear {
                factor: 10,
                low: 1,
                high: 4,
                steps: 10
            }
        }
    );
    assert_eq!(script.maps[0].value.name(), "llhist(uint, 10, 1, 4, 10)");
    for (text, message) in [
        (
            "@ = llhist(pid, 10, 0, 3)",
            "takes a value, then the factor",
        ),
        ("@ = llhist(pid, pid, 0, 3, 10)", "must be a constant"),
        ("@ = llhist(pid, 1, 0, 3, 1)", "factor must be at least 2"),
        ("@ = llhist(pid, 10, 3, 2, 10)", "the lowest first"),
        ("@ = llhist(pid, 10, -1, 2, 10)", "0 or more"),
        ("@ = llhist(pid, 10, 0, 2, 0)", "at least 1 bucket"),
        (
            "@ = llhist(pid, 10, 0, 18, 10)",
            "10 to the power 19 doesn't fit",
        ),
        (
            "@ = llhist(pid, 10, 0, 2, 3)",
            "must divide 10, 10 to the power 1",
        ),
        (
            "@ = llhist(pid, 2, 10, 20, 2048)",
            "buckets, more than 1000",
        ),
        (
            "@ = llhist(pid, 10, 0, 2, 10); @ = llhist(pid, 10, 0, 3, 10)",
            "llhist",
        ),
    ] {
        let err = check_err(&format!("kprobe:vfs_read {{ {text}; }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    // 10^18 is the largest power of 10 that fits in an i64.
    check_ok("kprobe:vfs_read { @ = llhist(pid, 10, 17, 17, 10); }");
}

#[test]
fn checks_print_with_a_count() {
    let script = check_ok("kprobe:vfs_read { @[comm] = count(); } END { print(@, 5 * 2); }");
    assert!(matches!(
        script.blocks[1].stmts[0],
        TypedStmt::Print { top: Some(10), .. }
    ));
    for (text, message) in [
        ("print(@, 0)", "a constant above 0"),
        ("print(@, nsecs)", "a constant above 0"),
        ("print(@, 1, 2)", "how many of its largest"),
        ("clear(@, 1)", "takes one map"),
    ] {
        let err = check_err(&format!(
            "kprobe:vfs_read {{ @[comm] = count(); }} END {{ {text}; }}"
        ));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn reads_dynamic_strings() {
    let script = check_ok("tracepoint:sched:sched_process_exec { @[args.filename] = count(); }");
    assert_eq!(
        script.maps[0].key,
        [Type::Str {
            len: DEFAULT_STR_LEN
        }]
    );
    assert_eq!(
        parse_format(
            "\tfield:__data_loc char[] name;\toffset:8;\tsize:4;\tsigned:0;",
            "x"
        )[0]
        .kind,
        FieldKind::DataLoc
    );
}

#[test]
fn checks_thread_variables() {
    let script = check_ok(
        "kprobe:vfs_read { self->start = nsecs; }
         kretprobe:vfs_read /self->start/ { @us = hist((nsecs - self->start) / 1000); delete(self->start); }",
    );
    let map = &script.maps[0];
    assert_eq!(map.display_name(), "self->start");
    assert_eq!(map.key, [Type::U64]);
    assert!(matches!(map.value, MapValue::Value { .. }));
    let err = check_err("kprobe:vfs_read { self->n = count(); }");
    assert_eq!(
        err.message,
        "`self->n` holds a value per thread, so it can't keep `count()`"
    );
}

#[test]
fn checks_strncmp() {
    let script = check_ok("kprobe:vfs_read /strncmp(comm, \"node\", 4) == 0/ { @ = count(); }");
    assert!(matches!(
        &script.blocks[0].predicate,
        Some(TypedExpr {
            kind: TypedExprKind::Binary { .. },
            ..
        })
    ));
    for (text, message) in [
        ("strncmp(comm, 1, 4)", "compares strings, not"),
        ("strncmp(comm, \"a\")", "takes two strings"),
        ("strncmp(comm, \"a\", pid)", "a constant above 0"),
        ("strncmp(comm, \"a\", 0)", "a constant above 0"),
    ] {
        let err = check_err(&format!("kprobe:vfs_read {{ @[{text}] = count(); }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    let script = check_ok(
        "BEGIN { printf(\"%d %d %d\", strncmp(\"abc\", \"abd\", 2), strncmp(\"abc\", \"abd\", 3), strncmp(\"ab\", \"abc\", 3)); }",
    );
    let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    let results: Vec<u64> = args.iter().map(|a| evaluate(a, &[])).collect();
    assert_eq!(results, [0, 1, 1]);
}

#[test]
fn checks_string_functions() {
    let key = |text: &str| {
        let script = check_ok(&format!("kprobe:vfs_read {{ @[{text}] = count(); }}"));
        first_key(&script).clone()
    };
    // The length of a literal is a constant.
    assert_eq!(key("strlen(\"abc\")").kind, TypedExprKind::Int(3));
    assert_eq!(key("strlen(comm)").ty, Type::U64);
    assert_eq!(key("strstr(comm, \"a\")").ty, Type::I64);
    assert_eq!(key("str_concat(comm, \":\")").ty, Type::Str { len: 18 });
    // The bytes can come from memory, from an array in a tracepoint, and from
    // a string.
    key("memcmp(args.buf, args.buf, 256)");
    key("memcmp(args.file->f_path.dentry->d_iname, \"abc\", 4)");
    key("memcmp(buf(args.buf, 8), kptr(args.buf), 8)");
    key("memcmp(comm, \"abc\", 3)");
    for (text, message) in [
        ("strlen(1)", "takes strings, not an integer"),
        ("strlen()", "takes one string"),
        ("strlen(args.buf)", "takes strings, not an integer"),
        ("str_concat(comm)", "takes two strings"),
        (
            "str_concat(comm, kstack)",
            "takes strings, not a kernel stack",
        ),
        (
            "str_concat(str(args.buf, 200), str(args.buf))",
            "200 and 64 bytes, 264 together, over the limit of 256",
        ),
        ("strstr(comm)", "a string to look in and one to find"),
        ("strcontains(1, comm)", "takes strings, not an integer"),
        (
            "strcontains(str(args.buf, 256), str(args.buf, 65))",
            "looking for up to 65 bytes in up to 256 takes too much code",
        ),
        ("memcmp(args.buf, \"a\")", "takes two pointers"),
        ("memcmp(args.buf, \"a\", 3)", "this is 2 bytes long"),
        (
            "memcmp(args.buf, comm, args.count)",
            "a constant from 1 to 256",
        ),
        ("memcmp(args.buf, comm, 0)", "a constant from 1 to 256"),
        ("memcmp(args.buf, comm, 257)", "a constant from 1 to 256"),
        ("memcmp(args.buf, args.count, 8)", "needs a pointer"),
        ("memcmp(args.buf, username, 8)", "not a user name"),
    ] {
        let err = check_err(&format!("kprobe:vfs_read {{ @[{text}] = count(); }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    // This is exactly at the limit.
    key("strcontains(str(args.buf, 256), str(args.buf, 64))");
    key("str_concat(str(args.buf, 192), str(args.buf))");

    let script = check_ok(
        r#"BEGIN {
            $s = str_concat("abc", "abd");
            printf("%d %d %d %d %d %d %d %s", strlen($s), strstr($s, "abd"), strstr($s, "x"), strstr($s, ""),
                strcontains($s, "ca"), strcontains($s, "abcabdx"), memcmp($s, "abca", 4), str_concat($s, $s));
        }"#,
    );
    let [TypedStmt::Let { value, .. }, TypedStmt::Printf { args, .. }] =
        script.blocks[0].stmts.as_slice()
    else {
        panic!()
    };
    let vars = [Value::Str(evaluate_str(value, &[]).to_vec())];
    let results: Vec<i64> = args[..7]
        .iter()
        .map(|a| evaluate(a, &vars) as i64)
        .collect();
    assert_eq!(results, [6, 3, -1, 0, 1, 0, 0]);
    assert_eq!(*evaluate_str(&args[7], &vars), *b"abcabdabcabd");
    let err = check_err("BEGIN { printf(\"%d\", memcmp(kptr(1), kptr(2), 8)); }");
    assert!(err.message.contains("can't read"), "{}", err.message);
}

// In an unrolled loop, each pass is checked with the length that the string
// has by then. Other loops have a single body, in which the string has one
// length, so it can't get longer.
#[test]
fn refuses_strings_that_grow_in_a_loop() {
    check_ok(
        "kprobe:vfs_read { $s = \"\"; for $i in 0..8 { $s = str_concat($s, \"ab\"); } @[$s] = count(); }",
    );
    let grow = |body: &str| {
        format!(
            "kprobe:vfs_read {{ $s = \"\"; for $i in 0..args.count {{ {body} }} @[$s] = count(); }}"
        )
    };
    let err = check_err(&grow("$s = str_concat($s, \"ab\");"));
    assert!(
        err.message
            .contains("`$s` would get longer with each pass of this loop"),
        "{}",
        err.message
    );
    check_ok(&grow("$t = \"a\"; $t = str_concat($t, comm); $s = $t;"));
}

#[test]
fn checks_path() {
    let path = |text: &str| {
        let script = check_ok(text);
        let key = first_key(&script).clone();
        (key.kind, key.ty)
    };
    // `f_path` is at 8 in `struct file`, the first argument.
    let whole = TypedExprKind::Path {
        slot: 0,
        through: None,
        offset: 8,
    };
    for probe in ["fentry", "fexit"] {
        assert_eq!(
            path(&format!(
                "{probe}:vfs_read {{ @[path(args.file->f_path)] = count(); }}"
            )),
            (
                whole.clone(),
                Type::Str {
                    len: DEFAULT_PATH_LEN
                }
            )
        );
    }
    assert_eq!(
        path("fentry:dentry_open { @[path(args.path, 64)] = count(); }"),
        (
            TypedExprKind::Path {
                slot: 0,
                through: None,
                offset: 0
            },
            Type::Str { len: 64 }
        )
    );
    for (text, message) in [
        (
            "kprobe:vfs_read { @[path(args.file->f_path)] = count(); }",
            "only works in fentry, fexit and iter probes, not kprobe `vfs_read`",
        ),
        (
            "fentry:vfs_read { @[path(args.file)] = count(); }",
            "takes a `struct path`",
        ),
        (
            "fentry:vfs_read { @[path(args.count)] = count(); }",
            "takes a `struct path`",
        ),
        (
            "fentry:vfs_read { @[path(comm)] = count(); }",
            "takes a `struct path`",
        ),
        (
            "fentry:vfs_read { @[path(((struct file *)args.count)->f_path)] = count(); }",
            "has to come straight from the probe's arguments",
        ),
        (
            "fentry:vfs_read { @[path(args.file->f_path, 300)] = count(); }",
            "a number from 1 to 256",
        ),
        (
            "fentry:vfs_read { @[path()] = count(); }",
            "takes a `struct path`",
        ),
        (
            "BEGIN { print(path(1)); }",
            "BEGIN, END and interval blocks",
        ),
    ] {
        let err = check_err(text);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_socket_cookie() {
    let cookie = |text: &str| {
        let source = Source::new("-e", text).unwrap();
        let checked = check(&source, &parse(&source).unwrap(), &FakeTarget::new()).unwrap();
        // `socket_cookie()` can change a socket, so there is one warning for
        // each place that uses it.
        let codes: Vec<_> = checked.warnings.iter().map(|w| w.code).collect();
        assert_eq!(codes, [Code::SocketCookie], "{text}");
        let script = checked.script;
        let key = first_key(&script).clone();
        assert_eq!(key.ty, Type::U64);
        key.kind
    };
    let direct = |slot| TypedExprKind::SocketCookie {
        slot,
        through: None,
    };
    for (text, kind) in [
        (
            "fentry:tcp_sendmsg { @[socket_cookie(args.sk)] = count(); }",
            direct(0),
        ),
        (
            "fentry:tcp_push { @[socket_cookie(args.tp)] = count(); }",
            direct(8),
        ),
        // This is past the only argument.
        (
            "fexit:inet_csk_accept { @[socket_cookie(retval)] = count(); }",
            direct(8),
        ),
        (
            "fentry:inet_sendmsg { @[socket_cookie(args.sock->sk)] = count(); }",
            TypedExprKind::SocketCookie {
                slot: 0,
                through: Some(24),
            },
        ),
    ] {
        assert_eq!(cookie(text), kind, "{text}");
    }

    for (text, message) in [
        (
            "kprobe:tcp_sendmsg { @[socket_cookie(args.sk)] = count(); }",
            "only works in fentry and fexit probes, not kprobe `tcp_sendmsg`",
        ),
        (
            "fexit:tcp_sendmsg { @[socket_cookie(args.sk)] = count(); }",
            "may have freed the socket",
        ),
        (
            "fexit:inet_sendmsg { @[socket_cookie(args.sock->sk)] = count(); }",
            "may have freed the socket",
        ),
        (
            "fentry:kfree_skb { @[socket_cookie(args.skb->sk)] = count(); }",
            "has to come straight from the probe",
        ),
        (
            "fentry:tcp_sendmsg { @[socket_cookie((struct sock *)args.size)] = count(); }",
            "has to come straight from the probe",
        ),
        (
            "fentry:tcp_sendmsg { $sk = args.sk; @[socket_cookie($sk)] = count(); }",
            "takes a pointer to a `struct sock`",
        ),
        (
            "fentry:inet_sendmsg { @[socket_cookie(args.sock)] = count(); }",
            "takes a pointer to a `struct sock`",
        ),
        (
            "fentry:tcp_sendmsg { @[socket_cookie(args.size)] = count(); }",
            "takes a pointer to a `struct sock`",
        ),
        (
            "fentry:tcp_sendmsg { @[socket_cookie()] = count(); }",
            "takes a pointer to a `struct sock`",
        ),
        (
            "BEGIN { print(socket_cookie(1)); }",
            "BEGIN, END and interval blocks",
        ),
    ] {
        let err = check_err(text);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_formatted_values() {
    let script = check_ok(
        "kprobe:vfs_read {
             @[username, ntop(1)] = count();
             printf(\"%s %s %s %s\\n\", strftime(\"%H:%M\", nsecs), strftime(\"%F\", nsecs), strftime(\"%H:%M\", 0), strftime(\"%T\", nsecs));
         }",
    );
    assert_eq!(
        script.maps[0].key,
        [
            Type::Formatted(Formatted::User),
            Type::Formatted(Formatted::Ipv4)
        ]
    );
    assert_eq!(script.time_formats, ["%H:%M", "%F", "%T"]);
    let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[1] else {
        panic!()
    };
    let types: Vec<Type> = args.iter().map(|a| a.ty).collect();
    assert_eq!(
        types,
        [0, 1, 0, 2].map(|format| Type::Formatted(Formatted::Time { format }))
    );
    for (text, message) in [
        (
            "@[username + 1] = count()",
            "must be an integer, but this is a user name",
        ),
        (
            "$u = username",
            "can only be a map key or a `printf` `%s` argument",
        ),
        (
            "printf(\"%d\", username)",
            "needs an integer, but this is a user name",
        ),
        (
            "@[ntop(comm)] = count()",
            "the argument of `ntop()` must be an integer",
        ),
        (
            "@[strftime(\"%Q\", nsecs)] = count()",
            "unknown time conversion `%Q`",
        ),
        (
            "@[strftime(comm, nsecs)] = count()",
            "must be a string literal",
        ),
        ("@[username == comm] = count()", "can only be a map key"),
        ("@[strftime(\"%T\", nsecs)] = count()", "can't be a map key"),
    ] {
        let err = check_err(&format!("kprobe:vfs_read {{ {text}; }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn unrolls_for_loops() {
    // Each pass is a copy of the body with the counter as a constant.
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ for $i in 0..3 {{ @[$i] = sum(args.args[$i]); }} }}"
    ));
    let stmts = &script.blocks[0].stmts;
    assert_eq!(stmts.len(), 3);
    for (i, stmt) in stmts.iter().enumerate() {
        let TypedStmt::Update { keys, value, .. } = stmt else {
            panic!("{stmt:?}")
        };
        assert_eq!(keys[0].kind, TypedExprKind::Int(i as u64));
        let offset = 16 + 8 * i as u32;
        assert_eq!(
            value.as_ref().unwrap().kind,
            TypedExprKind::Arg { offset, size: 8 }
        );
    }
    // Loops can be nested, set variables in their bodies, and be used in
    // userspace blocks.
    let script = check_ok(
        "BEGIN { for $i in 1..3 { for $j in 0..$i { $x = $i * 10 + $j; printf(\"%d\\n\", $x); } } }",
    );
    assert_eq!(script.blocks[0].stmts.len(), 6);
    // A loop with an empty range doesn't run at all.
    let script = check_ok("BEGIN { for $i in 3..3 { printf(\"x\"); } }");
    assert!(script.blocks[0].stmts.is_empty());
    for (text, message) in [
        ("BEGIN { for $i in 0..\"x\" { } }", "an integer"),
        (
            "tracepoint:raw_syscalls:sys_enter { for $i in 0..101 { printf(\"x\"); } }",
            "at most 100",
        ),
        (
            "tracepoint:raw_syscalls:sys_enter { for $i in 0..20 { for $j in 0..20 { printf(\"x\"); } } }",
            "for each pass of the loops around it",
        ),
        ("BEGIN { for $i in 0..2 { $i = 1; } }", "can't be set"),
        ("BEGIN { for $i in 0..nsecs { $i = 1; } }", "can't be set"),
        (
            "BEGIN { for $i in 0..nsecs { for $j in 0..nsecs { } } }",
            "a loop inside a loop whose bounds aren't constants needs constant bounds",
        ),
        (
            "BEGIN { for $i in 0..2 { for $i in 0..2 { } } }",
            "already in use",
        ),
        ("BEGIN { $i = 1; for $i in 0..2 { } }", "already in use"),
    ] {
        let err = check_err(text);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    // Code after a loop whose body always exits never runs.
    let checked = check_with(
        "BEGIN { for $i in 0..3 { exit(); } printf(\"x\"); }",
        &FakeTarget::new(),
    )
    .unwrap();
    assert_eq!(checked.warnings[0].code, Code::UnreachableCode);
    assert_eq!(checked.script.blocks[0].stmts.len(), 1);
}

#[test]
fn runs_loops_with_bounds_known_at_run_time() {
    // If the bounds aren't constants, the loop has a counter variable, and
    // another variable for its end.
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ $n = args.id; for $i in 0..$n {{ @[$i] = count(); if ($i > 3) {{ break; }} }} @done = count(); }}"
    ));
    let stmts = &script.blocks[0].stmts;
    assert_eq!(stmts.len(), 3);
    let TypedStmt::Loop {
        counter: Some(counter),
        body,
        ..
    } = &stmts[1]
    else {
        panic!("{:?}", stmts[1])
    };
    assert_eq!(counter.start.kind, TypedExprKind::Int(0));
    assert_eq!(counter.end.kind, TypedExprKind::Var(0));
    // The literal 0 is signed, so the counter is signed too.
    assert!(counter.signed);
    assert_eq!(script.blocks[0].vars, [8, 8, 8]);
    let TypedStmt::Update { keys, .. } = &body[0] else {
        panic!("{body:?}")
    };
    assert_eq!(keys[0].kind, TypedExprKind::Var(counter.var));
    assert_eq!(keys[0].ty, Type::I64);
    assert!(
        matches!(&body[1], TypedStmt::If { then, .. } if matches!(then[..], [TypedStmt::Break { .. }]))
    );

    assert_eq!(counter.max_passes, 100);

    // Unrolled loops around this one or in it reduce the number of passes that
    // it can have.
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter { for $j in 0..4 { for $i in 0..nsecs { for $k in 0..5 { printf(\"x\"); } } } }",
    );
    let stmts = &script.blocks[0].stmts;
    assert_eq!(stmts.len(), 4);
    let TypedStmt::Loop {
        counter: Some(counter),
        body,
        ..
    } = &stmts[0]
    else {
        panic!("{stmts:?}")
    };
    assert_eq!(counter.max_passes, 5);
    assert_eq!(body.len(), 5);

    // The body may not run at all, so variables that are set in it aren't set
    // after the loop.
    let err = check_err("BEGIN { for $i in 0..nsecs { $x = 1; } printf(\"%d\", $x); }");
    assert_eq!(err.code, Code::UnsetVariable);
}

#[test]
fn runs_long_loops_through_bpf_loop_or_in_userspace() {
    let with_loop = FakeTarget {
        bpf_loop: true,
        ..FakeTarget::new()
    };
    let counter = |text: &str, target: &FakeTarget| -> Counter {
        let checked = check_with(text, target).unwrap_or_else(|d| panic!("{text}: {d:?}"));
        match &checked.script.blocks[0].stmts[0] {
            TypedStmt::Loop {
                counter: Some(counter),
                ..
            } => counter.clone(),
            other => panic!("{text}: {other:?}"),
        }
    };
    // With `bpf_loop`, a loop in a probe is a callback with up to 10000
    // passes, whatever is unrolled inside it. A loop with constant bounds that
    // is too long to unroll also becomes a callback.
    for text in [
        format!("{SYS_ENTER} {{ for $i in 0..args.id {{ @[$i] = count(); }} }}"),
        format!(
            "{SYS_ENTER} {{ for $i in 0..args.id {{ for $j in 0..50 {{ @[$j] = count(); }} }} }}"
        ),
        format!("{SYS_ENTER} {{ for $i in 0..5000 {{ @[$i] = count(); }} }}"),
    ] {
        let counter = counter(&text, &with_loop);
        assert!(counter.callback, "{text}");
        assert_eq!(counter.max_passes, MAX_LONG_LOOP_PASSES, "{text}");
    }
    // Short constant loops are still unrolled.
    let checked = check_with(
        &format!("{SYS_ENTER} {{ for $i in 0..3 {{ @[$i] = count(); }} }}"),
        &with_loop,
    )
    .unwrap();
    assert_eq!(checked.script.blocks[0].stmts.len(), 3);
    // In userspace, loops can be long without `bpf_loop`.
    let counter = counter(
        "BEGIN { for $i in 0..5000 { printf(\"x\"); } }",
        &FakeTarget::new(),
    );
    assert!(!counter.callback);
    assert_eq!(counter.max_passes, MAX_LONG_LOOP_PASSES);
    // There is still a limit, and an inner loop still has to be unrolled.
    for (text, message) in [
        (
            format!("{SYS_ENTER} {{ for $i in 0..10001 {{ }} }}"),
            "at most 10000",
        ),
        (
            "BEGIN { for $i in 0..10001 { } }".to_string(),
            "at most 10000",
        ),
        (
            format!(
                "{SYS_ENTER} {{ for $i in 0..args.id {{ for $j in 0..200 {{ @[$j] = count(); }} }} }}"
            ),
            "at most 100",
        ),
    ] {
        let err = check_with(&text, &with_loop).expect_err(&text);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    // Without `bpf_loop`, the note says which kernels can run longer loops.
    let err = check_err(&format!("{SYS_ENTER} {{ for $i in 0..101 {{ }} }}"));
    assert!(
        err.notes.iter().any(|n| n.contains("5.17")),
        "{:?}",
        err.notes
    );
}

#[test]
fn breaks_out_of_loops() {
    // The passes of an unrolled loop with a `break` are kept in one statement,
    // so that the `break` can jump past them.
    let script =
        check_ok("BEGIN { for $i in 0..3 { if ($i == nsecs) { break; } printf(\"%d\", $i); } }");
    let TypedStmt::Loop {
        counter: None,
        body,
        ..
    } = &script.blocks[0].stmts[0]
    else {
        panic!("{:?}", script.blocks[0].stmts)
    };
    assert_eq!(body.len(), 6);
    // Without a `break`, the passes are statements of the block.
    let script = check_ok("BEGIN { for $i in 0..3 { printf(\"%d\", $i); } }");
    assert_eq!(script.blocks[0].stmts.len(), 3);

    // If a pass always breaks, it is the last one. The code after the loop
    // still runs.
    let checked = check_with(
        "BEGIN { for $i in 0..3 { printf(\"%d\", $i); break; printf(\"no\"); } printf(\"after\"); }",
        &FakeTarget::new(),
    )
    .unwrap();
    let stmts = &checked.script.blocks[0].stmts;
    assert_eq!(stmts.len(), 2);
    let TypedStmt::Loop { body, .. } = &stmts[0] else {
        panic!("{stmts:?}")
    };
    assert!(matches!(
        body[..],
        [TypedStmt::Printf { .. }, TypedStmt::Break { .. }]
    ));
    assert!(matches!(stmts[1], TypedStmt::Printf { .. }));
    assert_eq!(checked.warnings[0].code, Code::UnreachableCode);
    assert!(
        checked.warnings[0].message.contains("`break` comes first"),
        "{}",
        checked.warnings[0].message
    );

    // A variable that is set in a loop with a `break` might not be set after
    // the loop.
    let err = check_err(
        "BEGIN { for $i in 0..3 { if ($i == nsecs) { break; } $x = 1; } printf(\"%d\", $x); }",
    );
    assert_eq!(err.code, Code::UnsetVariable);
    // Within the loop, a variable that is set on one side of an `if` counts as
    // set if the other side breaks.
    check_ok(
        "BEGIN { for $i in 0..3 { if ($i == nsecs) { break; } else { $x = 1; } printf(\"%d\", $x); } }",
    );
    // A loop that always exits, and has no `break`, still ends the block.
    let checked = check_with(
        "BEGIN { for $i in 0..nsecs { exit(); } printf(\"x\"); }",
        &FakeTarget::new(),
    )
    .unwrap();
    assert!(checked.warnings.is_empty(), "{:?}", checked.warnings);
}

#[test]
fn continues_loops() {
    // Each pass of an unrolled loop with a `continue` has its own statement,
    // so that the `continue` can jump past it.
    let script =
        check_ok("BEGIN { for $i in 0..3 { if ($i == nsecs) { continue; } printf(\"%d\", $i); } }");
    let stmts = &script.blocks[0].stmts;
    assert_eq!(stmts.len(), 3);
    assert!(
        stmts
            .iter()
            .all(|s| matches!(s, TypedStmt::Pass { body, .. } if body.len() == 2)),
        "{stmts:?}"
    );
    // A pass that always continues doesn't end the loop. The code after the
    // `continue` is left out, with a warning.
    let checked = check_with(
        "BEGIN { for $i in 0..3 { printf(\"%d\", $i); continue; printf(\"no\"); } printf(\"after\"); }",
        &FakeTarget::new(),
    )
    .unwrap();
    let stmts = &checked.script.blocks[0].stmts;
    assert_eq!(stmts.len(), 4, "{stmts:?}");
    assert!(
        checked.warnings[0]
            .message
            .contains("`continue` comes first"),
        "{}",
        checked.warnings[0].message
    );
    // A variable that is set after a `continue` might not be set after its
    // pass.
    let err = check_err(
        "BEGIN { for $i in 0..3 { if ($i == nsecs) { continue; } $x = 1; } printf(\"%d\", $x); }",
    );
    assert_eq!(err.code, Code::UnsetVariable);
    check_ok(
        "BEGIN { for $i in 0..3 { if ($i == nsecs) { continue; } else { $x = 1; } printf(\"%d\", $x); } }",
    );
    // `continue` and `break` also work in a loop that isn't unrolled.
    let script = check_ok(
        "BEGIN { for $i in 0..nsecs { if ($i == 2) { continue; } if ($i == 5) { break; } } }",
    );
    assert!(matches!(
        script.blocks[0].stmts[0],
        TypedStmt::Loop {
            counter: Some(_),
            ..
        }
    ));
}

// A `continue` can skip a `break`, `return` or `exit()` further down, so the
// passes after it and the code after the loop can still run.
#[test]
fn unrolls_every_pass_when_a_continue_can_skip_the_end() {
    for end in ["break;", "return;", "exit();"] {
        let script = check_ok(&format!(
            "BEGIN {{ for $i in 0..3 {{ if ($i == nsecs) {{ continue; }} {end} }} printf(\"after\"); }}"
        ));
        let stmts = all_stmts(&script.blocks[0].stmts);
        let passes = stmts
            .iter()
            .filter(|s| matches!(s, TypedStmt::Pass { .. }))
            .count();
        assert_eq!(passes, 3, "{end} {stmts:?}");
        assert!(
            matches!(stmts.last(), Some(TypedStmt::Printf { .. })),
            "{end} {stmts:?}"
        );
    }
}

#[test]
fn returns_from_blocks() {
    let checked = check_with(
        &format!("{SYS_ENTER} {{ if (pid == 1) {{ return; }} $x = 1; return; @n = count(); }}"),
        &FakeTarget::new(),
    )
    .unwrap();
    let stmts = &checked.script.blocks[0].stmts;
    assert!(
        matches!(
            stmts[..],
            [
                TypedStmt::If { .. },
                TypedStmt::Let { .. },
                TypedStmt::Return { .. }
            ]
        ),
        "{stmts:?}"
    );
    assert!(
        checked.warnings[0].message.contains("`return` comes first"),
        "{}",
        checked.warnings[0].message
    );
    // A variable that is set on one side of an `if` counts as set if the other
    // side returns.
    check_ok(&format!(
        "{SYS_ENTER} {{ if (pid == 1) {{ return; }} else {{ $x = 1; }} @n[$x] = count(); }}"
    ));
    // If a pass returns, it is the last one of an unrolled loop.
    let script = check_ok("BEGIN { for $i in 0..3 { printf(\"%d\", $i); return; } }");
    assert_eq!(script.blocks[0].stmts.len(), 2);
}

#[test]
fn indexes_arrays_and_pointers() {
    // The tracepoint has an `unsigned long args[6]` at offset 16.
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @[args.args[1]] = count(); printf(\"%r\\n\", buf(args.args)); }}"
    ));
    assert_eq!(
        first_key(&script).kind,
        TypedExprKind::Arg {
            offset: 24,
            size: 8
        }
    );
    assert_eq!(first_key(&script).ty, Type::Int { signed: false });
    let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[1] else {
        panic!()
    };
    assert_eq!(
        args[0].ty,
        Type::Bytes {
            len: 48,
            address: false
        }
    );
    // The first is a BTF array, and the second goes through a BTF pointer.
    let script = check_ok(
        "kprobe:vfs_read { @[args.file->f_path.dentry->d_iname[3], args.file->f_path.dentry->d_name.name[2]] = count(); }",
    );
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    // d_iname is at byte 56 of the dentry.
    assert!(
        matches!(
            keys[0].kind,
            TypedExprKind::Load {
                offset: 59,
                size: 1,
                ..
            }
        ),
        "{:?}",
        keys[0]
    );
    let TypedExprKind::Load {
        offset: 2,
        size: 1,
        ptr,
        ..
    } = &keys[1].kind
    else {
        panic!("{:?}", keys[1])
    };
    // This is the pointer d_name.name, at byte 32 + 8 of the dentry.
    assert!(
        matches!(
            ptr.kind,
            TypedExprKind::Load {
                offset: 40,
                size: 8,
                ..
            }
        ),
        "{ptr:?}"
    );
    for (text, message) in [
        (
            format!("{SYS_ENTER} {{ @[args.args[6]] = count(); }}"),
            "the index must be below 6",
        ),
        (
            format!("{SYS_ENTER} {{ @[args.args] = count(); }}"),
            "is an array of 6",
        ),
        (
            format!("{SYS_ENTER} {{ @[args.args[-1]] = count(); }}"),
            "must be from 0",
        ),
        (
            format!("{SYS_ENTER} {{ @[args.args[comm]] = count(); }}"),
            "an index",
        ),
        (
            format!("{SYS_ENTER} {{ @[args.id[0]] = count(); }}"),
            "isn't an array",
        ),
        (
            format!("{SYS_ENTER} {{ @[pid[0]] = count(); }}"),
            "only arrays and kernel pointers",
        ),
        (
            "kprobe:vfs_read { @[args.file->f_path.dentry->d_iname[32]] = count(); }".to_string(),
            "has 32 elements",
        ),
        (
            "kprobe:vfs_read { @[args.count[0]] = count(); }".to_string(),
            "can't be indexed",
        ),
    ] {
        let err = check_err(&text);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn indexes_with_values_known_at_run_time() {
    use crate::syntax::ast::BinaryOp;
    // An array in a tracepoint is read through the address of the context, and
    // the index is compared with its length. `args.args` has 6 `u64`s at
    // offset 16.
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ $i = args.id; @[args.args[$i]] = count(); }}"
    ));
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[1] else {
        panic!()
    };
    let TypedExprKind::Load {
        ptr,
        offset: 0,
        size: 8,
        user: false,
    } = &keys[0].kind
    else {
        panic!("{:?}", keys[0])
    };
    let TypedExprKind::Cond {
        cond,
        then,
        otherwise,
    } = &ptr.kind
    else {
        panic!("{ptr:?}")
    };
    let TypedExprKind::Binary {
        op: BinaryOp::Lt,
        rhs,
        ..
    } = &cond.kind
    else {
        panic!("{cond:?}")
    };
    assert_eq!(rhs.kind, TypedExprKind::Int(6));
    assert_eq!(otherwise.kind, TypedExprKind::Int(0));
    let TypedExprKind::Binary {
        op: BinaryOp::Add,
        lhs: base,
        rhs: skip,
    } = &then.kind
    else {
        panic!("{then:?}")
    };
    let TypedExprKind::Binary {
        op: BinaryOp::Add,
        lhs: context,
        rhs: field,
    } = &base.kind
    else {
        panic!("{base:?}")
    };
    assert_eq!(context.kind, TypedExprKind::Context);
    assert_eq!(field.kind, TypedExprKind::Int(16));
    // The index is masked to less than 8, which is the next power of two after
    // 6, and multiplied by 8.
    let TypedExprKind::Binary {
        op: BinaryOp::Mul,
        lhs: masked,
        rhs: size,
    } = &skip.kind
    else {
        panic!("{skip:?}")
    };
    assert_eq!(size.kind, TypedExprKind::Int(8));
    assert!(
        matches!(&masked.kind, TypedExprKind::Binary { op: BinaryOp::BitAnd, rhs, .. } if rhs.kind == TypedExprKind::Int(7)),
        "{masked:?}"
    );

    // The index of a BTF array is also compared with its length, and the
    // address of an element past the end is 0. The index of a pointer isn't
    // checked.
    let script = check_ok(
        "kprobe:vfs_read { $i = args.count; @[args.file->f_path.dentry->d_iname[$i], args.file->f_path.dentry->d_name.name[$i]] = count(); }",
    );
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[1] else {
        panic!()
    };
    let TypedExprKind::Load {
        ptr,
        offset: 0,
        size: 1,
        ..
    } = &keys[0].kind
    else {
        panic!("{:?}", keys[0])
    };
    assert!(
        matches!(&ptr.kind, TypedExprKind::Cond { cond, .. } if matches!(&cond.kind, TypedExprKind::Binary { op: BinaryOp::Lt, rhs, .. } if rhs.kind == TypedExprKind::Int(32))),
        "{ptr:?}"
    );
    let TypedExprKind::Load {
        ptr,
        offset: 0,
        size: 1,
        ..
    } = &keys[1].kind
    else {
        panic!("{:?}", keys[1])
    };
    let TypedExprKind::Binary {
        op: BinaryOp::Add,
        lhs,
        rhs,
    } = &ptr.kind
    else {
        panic!("{ptr:?}")
    };
    // These are the pointer d_name.name and the index itself, because each
    // element is one byte.
    assert!(
        matches!(
            lhs.kind,
            TypedExprKind::Load {
                offset: 40,
                size: 8,
                ..
            }
        ),
        "{lhs:?}"
    );
    assert!(matches!(rhs.kind, TypedExprKind::Var(0)), "{rhs:?}");
}

#[test]
fn reads_bitfields() {
    use crate::syntax::ast::BinaryOp;
    let script =
        check_ok("kprobe:vfs_read { @[args.file->f_mode, args.file->f_sbits] = count(); }");
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    // f_mode has 3 unsigned bits at bit 320, which is in byte 40: (byte >> 0)
    // & 7.
    let TypedExprKind::Binary {
        op: BinaryOp::BitAnd,
        lhs,
        rhs,
    } = &keys[0].kind
    else {
        panic!("{:?}", keys[0])
    };
    assert_eq!(rhs.kind, TypedExprKind::Int(7));
    let TypedExprKind::Binary {
        op: BinaryOp::Shr,
        lhs: load,
        rhs: shift,
    } = &lhs.kind
    else {
        panic!("{lhs:?}")
    };
    assert_eq!(shift.kind, TypedExprKind::Int(0));
    assert!(matches!(
        load.kind,
        TypedExprKind::Load {
            offset: 40,
            size: 1,
            ..
        }
    ));
    assert_eq!(keys[0].ty, Type::Int { signed: false });
    // f_sbits has 6 signed bits from bit 323, which continue into byte 41.
    // This takes a 2-byte load, shifted up to the top and back down
    // arithmetically.
    let TypedExprKind::Binary {
        op: BinaryOp::Shr,
        lhs,
        rhs,
    } = &keys[1].kind
    else {
        panic!("{:?}", keys[1])
    };
    assert_eq!(rhs.kind, TypedExprKind::Int(58));
    let TypedExprKind::Binary {
        op: BinaryOp::Shl,
        lhs: load,
        rhs: up,
    } = &lhs.kind
    else {
        panic!("{lhs:?}")
    };
    assert_eq!(up.kind, TypedExprKind::Int(64 - 3 - 6));
    assert!(matches!(
        load.kind,
        TypedExprKind::Load {
            offset: 40,
            size: 2,
            ..
        }
    ));
    assert_eq!(keys[1].ty, Type::Int { signed: true });
}

#[test]
fn reads_module_functions_types() {
    let mut target = FakeTarget::new();
    target.modules = fake_modules(target.btf);
    let script = check_with(
        "kprobe:nf_conn_in { @[args.ct->status, args.ct->file->f_flags, args.dir] = count(); }",
        &target,
    )
    .unwrap_or_else(|d| panic!("{}", d.message))
    .script;
    assert_eq!(script.blocks.len(), 1);
    // This wildcard matches functions in two modules whose structs have the
    // same type ID, so each probe is checked with the types of its own module.
    let script = check_with("kprobe:*_conn_in { @[func, args.dir] = count(); }", &target)
        .unwrap_or_else(|d| panic!("{}", d.message))
        .script;
    assert_eq!(script.blocks.len(), 2);
    let err = check_with("kprobe:*_conn_in { @[args.ct->count] = count(); }", &target)
        .expect_err("nf_conn has no count");
    assert!(err.message.contains("count"), "{}", err.message);
    // A trampoline on a module's function has the name of the module, because
    // it has to be loaded with the module's BTF.
    let script = check_with("fentry:nf_conn_in { @[args.dir] = count(); }", &target)
        .unwrap_or_else(|d| panic!("{}", d.message))
        .script;
    assert!(matches!(
        &script.blocks[0].attach[..],
        [AttachPoint::Function { module: Some(m), .. }] if m == "nf_fake"
    ));
    assert!(check_with("kprobe:missing_fn { @ = count(); }", &target).is_err());
}

#[test]
fn attaches_inside_functions() {
    let names = |text: &str| -> Vec<String> {
        let script = check_ok(text);
        let points = script.blocks.iter().flat_map(|b| &b.attach);
        points.map(AttachPoint::name).collect()
    };
    // Offsets are shown in hex, however they were written. An offset of 0 is
    // the start of the function, so the arguments can be read.
    assert_eq!(names("kprobe:vfs_read+32 { }"), ["kprobe:vfs_read+0x20"]);
    assert_eq!(
        names("kprobe:vmlinux:vfs_read+0x20 { }"),
        ["kprobe:vmlinux:vfs_read+0x20"]
    );
    assert_eq!(
        names("kprobe:vfs_read+0 { @[args.count] = count(); }"),
        ["kprobe:vfs_read"]
    );
    assert_eq!(
        names("uprobe:fake:main+8, uprobe:fake:main+0x8, uprobe:fake:main { @[func] = count(); }"),
        ["uprobe:/bin/fake:main+0x8", "uprobe:/bin/fake:main"]
    );
    // For an address inside a function, `func` is the name of that function.
    let script = check_ok("uprobe:fake:0x401008 { @[func, probe] = count(); }");
    assert!(matches!(
        &script.blocks[0].attach[..],
        [AttachPoint::User { symbol, into: 8, address: Some(0x401008), offset: 0x1008, .. }]
            if symbol == "main"
    ));
    assert_eq!(
        script.blocks[0].attach[0].name(),
        "uprobe:/bin/fake:0x401008"
    );
    // Registers can be read there, but arguments can't.
    let register = if cfg!(target_arch = "x86_64") {
        "rax"
    } else {
        "x0"
    };
    check_ok(&format!(
        "kprobe:vfs_read+4 {{ @[reg(\"{register}\")] = count(); }}"
    ));
    for (text, code, message) in [
        (
            "kprobe:vfs_read+4 { @[args.count] = count(); }",
            Code::ProbeUnverified,
            "past a function's start",
        ),
        (
            "uprobe:fake:main+4 { @[args.arg0] = count(); }",
            Code::ProbeUnverified,
            "past a function's start",
        ),
        (
            "uprobe:fake:0x401000 { @[args.arg0] = count(); }",
            Code::ProbeUnverified,
            "past a function's start",
        ),
        (
            "kprobe:vfs_read+0x200 { }",
            Code::InvalidProbe,
            "0x200 bytes long",
        ),
        (
            "uprobe:fake:main+16 { }",
            Code::InvalidProbe,
            "0x10 bytes long",
        ),
        (
            "uprobe:fake:main+3 { }",
            Code::InvalidProbe,
            "middle of an instruction",
        ),
        (
            "uprobe:fake:0x401001 { }",
            Code::InvalidProbe,
            "middle of an instruction",
        ),
        (
            "uprobe:fake:0x900000 { }",
            Code::InvalidProbe,
            "isn't in a part",
        ),
        ("kprobe:vfs_*+4 { }", Code::InvalidProbe, "not a wildcard"),
        (
            "kprobe:vfs_read+x { }",
            Code::InvalidProbe,
            "isn't an offset",
        ),
        (
            "kprobe:vfs_read++4 { }",
            Code::InvalidProbe,
            "isn't an offset",
        ),
        (
            "kretprobe:vfs_read+4 { }",
            Code::InvalidProbe,
            "can't have an offset",
        ),
        (
            "fentry:vfs_read+4 { }",
            Code::InvalidProbe,
            "can't have an offset",
        ),
        (
            "uretprobe:fake:main+4 { }",
            Code::InvalidProbe,
            "can't have an offset",
        ),
        (
            "uretprobe:fake:0x401000 { }",
            Code::InvalidProbe,
            "needs a function",
        ),
        (
            "uprobe:/bin/*:0x401000 { }",
            Code::InvalidProbe,
            "matches 2 files",
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
    // If the size of the function isn't known, there is a warning.
    let checked = check_with("kprobe:vfs_write+4 { }", &FakeTarget::new()).unwrap();
    assert_eq!(checked.warnings[0].code, Code::ProbeUnverified);
}

#[test]
fn checks_the_module_a_probe_names() {
    let mut target = FakeTarget::new();
    target.modules = fake_modules(target.btf);
    let check = |text: &str| check_with(text, &target);
    let ok = |text: &str| {
        let checked = check(text).unwrap_or_else(|d| panic!("{text}: {}", d.message));
        assert!(checked.warnings.is_empty(), "{:?}", checked.warnings);
        checked.script
    };
    let script = ok("fentry:nf_fake:nf_conn_in { @[args.ct->status] = count(); }");
    let [point] = &script.blocks[0].attach[..] else {
        panic!("{:?}", script.blocks[0].attach)
    };
    assert_eq!(point.name(), "fentry:nf_fake:nf_conn_in");
    assert!(
        matches!(point, AttachPoint::Function { module: Some(m), function, .. }
            if m == "nf_fake" && function == "nf_conn_in")
    );
    // A wildcard after the name of a module only matches that module's
    // functions.
    let script = ok("kprobe:other_mod:* { @[args.ct->count] = count(); }");
    assert_eq!(script.blocks[0].attach.len(), 1);
    assert_eq!(
        script.blocks[0].attach[0].name(),
        "kprobe:other_mod:other_conn_in"
    );
    // `vmlinux` is the kernel itself.
    let script = ok("kprobe:vmlinux:vfs_read { @[args.count] = count(); }");
    assert!(matches!(
        &script.blocks[0].attach[..],
        [AttachPoint::Function { module: None, .. }]
    ));
    for (text, code, message, note) in [
        (
            "kprobe:nf_fake:other_conn_in { }",
            Code::ProbeNotFound,
            "has no function",
            "`other_mod` has one",
        ),
        (
            "kprobe:nf_fake:vfs_read { }",
            Code::ProbeNotFound,
            "has no function",
            "`vmlinux:vfs_read`",
        ),
        (
            "kprobe:vmlinux:nf_conn_in { }",
            Code::ProbeNotFound,
            "the kernel itself has no",
            "`nf_fake` has one",
        ),
        (
            "kprobe:gone:vfs_read { }",
            Code::ProbeNotFound,
            "isn't loaded",
            "`vmlinux:vfs_read`",
        ),
        (
            "kprobe:nf_*:nf_conn_in { }",
            Code::InvalidProbe,
            "isn't a kernel module's name",
            "but not the module",
        ),
        (
            "kprobe:a:b:c { }",
            Code::InvalidProbe,
            "isn't a valid kprobe",
            "kprobe:MODULE:FUNCTION",
        ),
    ] {
        let err = check(text).expect_err(text);
        assert_eq!(err.code, code, "{text}");
        assert!(err.message.contains(message), "{text}: {}", err.message);
        assert!(
            err.notes.iter().any(|n| n.contains(note)),
            "{text}: {:?}",
            err.notes
        );
    }
}

#[test]
fn checks_buf_and_ntop_of_arrays() {
    const SOCK: &str = "tracepoint:sock:inet_sock_set_state";
    let script = check_ok(&format!(
        "{SOCK} {{ @[ntop(args.daddr_v6), ntop(args.daddr), buf(args.saddr_v6, 8)] = count();
           printf(\"%r %s\\n\", buf(args.skaddr, 16), ntop(args.saddr)); }}"
    ));
    let TypedStmt::Update { keys, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    assert_eq!(
        keys[0].ty,
        Type::Bytes {
            len: 16,
            address: true
        }
    );
    assert_eq!(
        keys[0].kind,
        TypedExprKind::ReadBytes(BytesFrom::Context { offset: 56 })
    );
    assert_eq!(
        keys[1].ty,
        Type::Bytes {
            len: 4,
            address: true
        }
    );
    assert_eq!(
        keys[2].ty,
        Type::Bytes {
            len: 8,
            address: false
        }
    );
    let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[1] else {
        panic!()
    };
    assert!(matches!(
        &args[0].kind,
        TypedExprKind::ReadBytes(BytesFrom::Memory { user: false, .. })
    ));
    // Syscall pointers are to user memory.
    let script = check_ok(
        "tracepoint:syscalls:sys_enter_openat { printf(\"%r\\n\", buf(args.filename, 4)); }",
    );
    let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    assert!(matches!(
        &args[0].kind,
        TypedExprKind::ReadBytes(BytesFrom::Memory { user: true, .. })
    ));
    for (text, message) in [
        ("@[buf(args.skaddr)] = count()", "needs a length"),
        (
            "@[buf(args.saddr_v6, 20)] = count()",
            "reads at most 16 bytes",
        ),
        ("@[buf(args.skaddr, 65)] = count()", "from 1 to 64"),
        (
            "$a = buf(args.skaddr, 8)",
            "can only be a map key or a `printf` `%r`",
        ),
        (
            "printf(\"%s\", buf(args.skaddr, 8))",
            "needs a string, but this is a buffer",
        ),
        ("printf(\"%r\", pid)", "needs a buffer from `buf()`"),
        ("@[ntop(args.saddr_v6) + 1] = count()", "an IP address"),
    ] {
        let err = check_err(&format!("{SOCK} {{ {text}; }}"));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_join() {
    let script =
        check_ok("tracepoint:syscalls:sys_enter_execve { printf(\"%s\\n\", join(args.argv)); }");
    let TypedStmt::Printf { args, .. } = &script.blocks[0].stmts[0] else {
        panic!()
    };
    assert_eq!(args[0].ty, Type::Joined);
    assert!(matches!(
        args[0].kind,
        TypedExprKind::Join { user: true, .. }
    ));
    for (text, message) in [
        (
            "@[join(args.argv)] = count()",
            "can only be a `printf` `%s` argument",
        ),
        (
            "$a = join(args.argv)",
            "can only be a `printf` `%s` argument",
        ),
        (
            "printf(\"%d\", join(args.argv))",
            "needs an integer, but this is joined strings",
        ),
        (
            "printf(\"%s\", join(args.argv, 2))",
            "takes an array of string pointers",
        ),
        ("printf(\"%s\", join(pid))", "only reads pointer arguments"),
    ] {
        let err = check_err(&format!(
            "tracepoint:syscalls:sys_enter_execve {{ {text}; }}"
        ));
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn says_which_functions_give_no_value() {
    for name in super::STATEMENTS {
        let err = check_err(&format!("{SYS_ENTER} {{ @m = count(); $x = {name}(@m); }}"));
        assert_eq!(
            err.message,
            format!("`{name}()` gives no value, so it must be a statement of its own")
        );
    }
}

#[test]
fn lists_every_builtin_for_an_unknown_name() {
    let err = check_err("BEGIN { $x = nothing; }");
    assert_eq!(err.code, Code::UnknownName);
    for name in [
        "pid", "username", "cpid", "ppid", "ncpus", "retval", "curtask",
    ] {
        assert!(
            err.notes[0].split([' ', ',']).any(|n| n == name),
            "{name}: {}",
            err.notes[0]
        );
    }
}

// A statement with the wrong arguments gets an error about those.
#[test]
fn explains_the_arguments_of_map_statements() {
    for name in ["printa", "zero", "trunc", "normalize"] {
        let err = check_err(&format!("BEGIN {{ {name}(); }}"));
        assert!(!err.message.contains("gives no value"), "{}", err.message);
    }
}

#[test]
fn knows_every_listed_function() {
    // Call each function with these lists of arguments. It is either accepted,
    // or refused because of its arguments or its place, but never because it
    // is unknown.
    let args = ["", "1", "@m", "\"%d\\n\", @m", "@m, 2"];
    for name in super::FUNCTIONS.iter().chain(&super::PAIR_FUNCTIONS) {
        let known = args.iter().any(|args| {
            ["@x = {}; @m = count();", "{}; @m = count();"]
                .iter()
                .any(|shape| {
                    let call = format!("{name}({args})");
                    let text = format!(
                        "tracepoint:sched:sched_switch {{ {} }}",
                        shape.replace("{}", &call)
                    );
                    let source = Source::new("-e", &text).unwrap();
                    let script = parse(&source).unwrap();
                    !matches!(check(&source, &script, &FakeTarget::new()),
                    Err(err) if err.code == Code::UnknownFunction)
                })
        });
        assert!(known, "`{name}()` is unknown to the checker");
    }
    let err = check_err("tracepoint:sched:sched_switch { @ = nope(); }");
    assert_eq!(err.code, Code::UnknownFunction);
}

#[test]
fn checks_names_and_allowlisted_loads() {
    let script = check_ok(
        "tracepoint:raw_syscalls:sys_enter { @[syscall(args.id), usym(args.id)] = count(); }",
    );
    assert_eq!(
        script.maps[0].key,
        [Type::Formatted(Formatted::Syscall), Type::UserSymbol]
    );
    check_ok(include_str!("../../examples/tools/loads.scry"));
    for script in [
        r#"BEGIN { printf("%s", usym(0)); }"#,
        r#"BEGIN { printf("%s", syscall("read")); }"#,
        r#"BEGIN { $x = kglobal("unknown", 0); }"#,
        r#"interval:s:1 { $x = kglobal("avenrun", 3); }"#,
        r#"interval:s:1 { $x = kglobal("avenrun", nsecs); }"#,
        r#"profile:hz:1 { $x = kglobal("avenrun", 0); }"#,
    ] {
        check_err(script);
    }
}

#[test]
fn reads_only_user_scalars_with_btf_layouts() {
    let script =
        check_ok(r#"uprobe:fake:main { @x = user_field(args.arg1, "timespec64", "tv_nsec"); }"#);
    let TypedStmt::Update {
        value: Some(value), ..
    } = &script.blocks[0].stmts[0]
    else {
        panic!()
    };
    assert_eq!(value.ty, Type::I64);
    assert!(matches!(
        &value.kind,
        TypedExprKind::Load {
            user: true,
            offset: 8,
            size: 8,
            ..
        }
    ));
    for script in [
        r#"kprobe:vfs_read { @x = user_field(args.file, "file", "f_flags"); }"#,
        r#"uprobe:fake:main { @x = user_field(args.arg0, "file", "f_inode"); }"#,
        r#"uprobe:fake:main { @x = user_field(args.arg0, "file", "f_mode"); }"#,
        r#"uprobe:fake:main { @x = user_field(args.arg0, "file", "bad"); }"#,
        r#"uprobe:fake:main { @x = user_field(args.arg0, "bad", "tv_sec"); }"#,
    ] {
        check_err(script);
    }
}

#[test]
fn checks_bounded_prefixes() {
    let script = check_ok("uprobe:fake:main { @[buf(args.arg0, args.arg1, 11)] = count(); }");
    assert_eq!(script.maps[0].key, [Type::Prefix { max: 11 }]);
    assert_eq!(script.maps[0].key[0].size(), 24);
    for args in [
        "args.skaddr, pid, 65",
        "args.skaddr, pid, 0",
        "args.skaddr, pid, tid",
        "args.saddr, pid, 5",
        "args.saddr, comm, 2",
        "args.skaddr, pid",
    ] {
        check_err(&format!(
            "tracepoint:sock:inet_sock_set_state {{ @[buf({args})] = count(); }}"
        ));
    }
}

// Collects the byte offset of each read in `expr`, starting with the
// outermost.
fn load_offsets(expr: &TypedExpr, out: &mut Vec<u32>) {
    match &expr.kind {
        TypedExprKind::Load { ptr, offset, .. } => {
            out.push(*offset);
            load_offsets(ptr, out);
        }
        TypedExprKind::Binary { lhs, rhs, .. } => {
            load_offsets(lhs, out);
            load_offsets(rhs, out);
        }
        _ => {}
    }
}

#[test]
fn identifies_process_images_from_btf() {
    // As in the kernel, start_code is in an anonymous struct.
    let mut b = crate::btf::builder::Builder::new();
    let u64_ = b.int("long long unsigned int", 8, false);
    let ulong = b.int("long unsigned int", 8, false);
    // The types before mm_struct are two pointers and the anonymous struct.
    // task_struct comes after it.
    let mm = b.next_id() + 3;
    let mm_ptr = b.ptr(mm);
    let task_ptr = b.next_id() + 3;
    let task_ptr = b.ptr(task_ptr);
    let fields = b.composite(
        "",
        16,
        false,
        &[("mmap_base", ulong, 0, 0), ("start_code", ulong, 64, 0)],
    );
    assert_eq!(
        b.composite("mm_struct", 24, false, &[("", fields, 64, 0)]),
        mm
    );
    b.composite(
        "task_struct",
        64,
        false,
        &[
            ("mm", mm_ptr, 64, 0),
            ("group_leader", task_ptr, 192, 0),
            ("start_boottime", u64_, 320, 0),
        ],
    );
    let target = FakeTarget {
        btf: Box::leak(Box::new(crate::btf::Btf::parse(&b.build()).unwrap())),
        ..FakeTarget::new()
    };
    let image = super::places::image_identity(&target).expect("an identity");
    let mut offsets = Vec::new();
    load_offsets(&image, &mut offsets);
    // These are the start_boottime of the group leader, and then the
    // start_code of mm, twice.
    assert_eq!(offsets, [40, 24, 16, 8, 16, 8]);

    // Without the fields, stacks are named by process ID alone.
    assert!(super::places::image_identity(&FakeTarget::new()).is_none());
}

#[test]
fn checks_kernel_symbols() {
    let script = check_ok(&format!(r#"{SYS_ENTER} {{ @[ksym(args.id)] = count(); }}"#));
    assert_eq!(
        script.maps[0].key,
        [Type::Formatted(Formatted::KernelSymbol)]
    );
    let script = check_ok(&format!(
        r#"{SYS_ENTER} {{ @ = sum(kaddr("init_task") + 8); }}"#
    ));
    let TypedExprKind::Binary { lhs, .. } = &first_key(&script).kind else {
        panic!("{:?}", first_key(&script));
    };
    assert_eq!(lhs.kind, TypedExprKind::Int(0xffff_ffff_8240_0000));
    // These don't describe the traced event, so they also work in other
    // blocks.
    check_ok(r#"BEGIN { printf("%s\n", ksym(kaddr("init_task"))); }"#);
    for (text, code) in [
        (r#"kaddr("nope")"#, Code::ProbeUnverified),
        ("kaddr(1)", Code::TypeMismatch),
        ("kaddr()", Code::WrongArgCount),
        ("ksym()", Code::WrongArgCount),
        ("ksym(comm)", Code::TypeMismatch),
        ("ksym(1) + 1", Code::TypeMismatch),
    ] {
        let err = check_err(&format!("{SYS_ENTER} {{ @[{text}] = count(); }}"));
        assert_eq!(err.code, code, "{text}: {}", err.message);
    }
}

#[test]
fn checks_errors_signals_and_mac_addresses() {
    let script = check_ok(&format!(
        "{SYS_ENTER} {{ @[strerror(-args.id), signal_name(args.id)] = count(); }}"
    ));
    assert_eq!(
        script.maps[0].key,
        [
            Type::Formatted(Formatted::Error),
            Type::Formatted(Formatted::Signal)
        ]
    );
    check_ok(r#"BEGIN { printf("%s %s\n", strerror(2), signal_name(9)); }"#);
    // These are the first bytes of a longer array, and bytes read through a
    // pointer.
    for mac in [
        "args.file->f_path.dentry->d_iname",
        "args.file->f_path.dentry->d_name.name",
    ] {
        let script = check_ok(&format!(
            "kprobe:vfs_read {{ @[macaddr({mac})] = count(); print(macaddr({mac})); }}"
        ));
        assert_eq!(
            script.maps[0].key,
            [Type::Bytes {
                len: 6,
                address: true
            }]
        );
        assert_eq!(script.formats[0].text, "%s\n");
    }
    for (text, message) in [
        (
            "tracepoint:sock:inet_sock_set_state { print(macaddr(args.daddr)); }",
            "takes 6 bytes, but this is 4",
        ),
        ("BEGIN { print(macaddr(1)); }", "can't read"),
        ("BEGIN { print(macaddr()); }", "takes an array or pointer"),
        ("BEGIN { print(strerror(\"x\")); }", "must be an integer"),
        (
            "kprobe:vfs_read { $m = macaddr(args.file->f_path.dentry->d_iname); }",
            "a MAC address can only be a map key",
        ),
    ] {
        let err = check_err(text);
        assert!(err.message.contains(message), "{text}: {}", err.message);
    }
}

#[test]
fn checks_cgroups() {
    let script = check_ok(&format!(
        r#"{SYS_ENTER} /cgroup == cgroupid("/system.slice")/ {{ @[cgroup_path(cgroup)] = count(); }}"#
    ));
    assert_eq!(script.maps[0].key, [Type::Formatted(Formatted::Cgroup)]);
    let Some(TypedExprKind::Binary { rhs, .. }) =
        script.blocks[0].predicate.as_ref().map(|p| &p.kind)
    else {
        panic!("{:?}", script.blocks[0].predicate);
    };
    assert_eq!(rhs.kind, TypedExprKind::Int(4242));
    let err = check_err(r#"BEGIN { print(cgroupid("/nope")); }"#);
    assert_eq!(err.code, Code::ProbeUnverified);
    assert!(
        err.message.contains("/nope doesn't exist"),
        "{}",
        err.message
    );
}

#[test]
fn checks_registers() {
    let (first, narrow) = if cfg!(target_arch = "x86_64") {
        ("rdi", "edi")
    } else {
        ("x0", "w0")
    };
    let offset = crate::arch::arg_offset(0).unwrap();
    for probe in [
        "kprobe:vfs_read",
        "kretprobe:vfs_read",
        "uprobe:/bin/fake:main",
        "usdt:/bin/fake:app:other",
    ] {
        let script = check_ok(&format!(r#"{probe} {{ @ = sum(reg("{first}")); }}"#));
        assert_eq!(
            first_key(&script).kind,
            TypedExprKind::Arg { offset, size: 8 },
            "{probe}"
        );
    }
    for (text, code) in [
        (
            format!(r#"kprobe:vfs_read {{ @ = sum(reg("{narrow}")); }}"#),
            Code::UnknownName,
        ),
        (
            r#"kprobe:vfs_read { @ = sum(reg(1)); }"#.to_string(),
            Code::TypeMismatch,
        ),
        (
            format!(r#"BEGIN {{ print(reg("{first}")); }}"#),
            Code::Unsupported,
        ),
        (
            format!(r#"{SYS_ENTER} {{ @ = sum(reg("{first}")); }}"#),
            Code::Unsupported,
        ),
        (
            format!(r#"fentry:vfs_read {{ @ = sum(reg("{first}")); }}"#),
            Code::Unsupported,
        ),
        // One of the kinds of probe in this block doesn't have them.
        (
            format!(r#"kprobe:vfs_read, {SYS_ENTER} {{ @ = sum(reg("{first}")); }}"#),
            Code::Unsupported,
        ),
    ] {
        let err = check_err(&text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
    }
}

#[test]
fn checks_stack_frames() {
    let key =
        |text: &str| check_ok(&format!("profile:hz:99 {{ @[{text}] = count(); }}")).maps[0].key[0];
    let stack = |user, depth, style| Type::Stack {
        user,
        frames: Frames { depth, style },
    };
    for (text, ty) in [
        ("kstack", Type::KSTACK),
        ("kstack(127)", Type::KSTACK),
        ("kstack(3)", stack(false, 3, FrameStyle::Named)),
        ("ustack(perf)", stack(true, 127, FrameStyle::Perf)),
        ("ustack(raw, 2 * 4)", stack(true, 8, FrameStyle::Raw)),
    ] {
        assert_eq!(key(text), ty, "{text}");
    }
    assert_eq!(key("kstack(perf, 3)").name(), "kstack(perf, 3)");
    assert_eq!(key("ustack(raw)").name(), "ustack(raw)");
    check_ok(
        "pair x[tid] = kprobe:vfs_read with { s = ustack(5) } -> kretprobe:vfs_read
        x:end { @[x.s] = count(); }",
    );
    for (text, code) in [
        ("kstack()", Code::WrongArgCount),
        ("kstack(0)", Code::TypeMismatch),
        ("kstack(128)", Code::TypeMismatch),
        ("kstack(pid)", Code::TypeMismatch),
        ("kstack(3, perf)", Code::WrongArgCount),
        ("kstack(flat)", Code::UnknownName),
    ] {
        let err = check_err(&format!("profile:hz:99 {{ @[{text}] = count(); }}"));
        assert_eq!(err.code, code, "{text}: {}", err.message);
    }
    let err = check_err("profile:hz:99 { @[kstack] = count(); @[kstack(3)] = count(); }");
    assert_eq!(err.code, Code::MapKeyMismatch);
    let err = check_err("BEGIN { @[kstack(3)] = 1; }");
    assert_eq!(err.code, Code::Unsupported);
}

#[test]
fn refuses_memory_reads_in_userspace_blocks() {
    // These blocks run in scry itself, which can't read kernel memory.
    for text in [
        "print(((struct task_struct *)1)->pid)",
        "print(((struct task_struct *)1)->comm)",
        "print(buf(((struct task_struct *)1)->comm))",
        "print(str(((struct file *)1)->f_path.dentry->d_name.name))",
        "$x = ((struct file *)1)->f_mode",
    ] {
        for block in ["BEGIN", "END", "interval:s:1"] {
            let err = check_err(&format!("{block} {{ {text}; }}"));
            assert_eq!(err.code, Code::Unsupported, "{text}");
            assert!(err.message.contains("can't read"), "{}", err.message);
        }
    }
    check_ok("BEGIN { print(sizeof(((struct task_struct *)1)->comm)); }");
}

#[test]
fn chooses_an_address_space() {
    // Collects whether each read in an expression is of user memory, ending
    // with the innermost.
    fn spaces(expr: &TypedExpr, found: &mut Vec<bool>) {
        match &expr.kind {
            TypedExprKind::Load { ptr, user, .. } | TypedExprKind::ReadStr { ptr, user } => {
                found.push(*user);
                spaces(ptr, found);
            }
            TypedExprKind::ReadBytes(BytesFrom::Memory { ptr, user }) => {
                found.push(*user);
                spaces(ptr, found);
            }
            TypedExprKind::Binary { lhs, .. } => spaces(lhs, found),
            _ => {}
        }
    }
    for (probe, text, expected) in [
        ("kprobe:vfs_read", "str(args.buf)", &[false][..]),
        ("kprobe:vfs_read", "str(uptr(args.buf))", &[true]),
        ("kprobe:vfs_read", "str(uptr(args.count))", &[true]),
        ("kprobe:vfs_read", "buf(uptr(args.buf) + 8, 4)", &[true]),
        ("kprobe:vfs_read", "buf(uptr(args.buf + 8), 4)", &[true]),
        ("kprobe:vfs_read", "macaddr(uptr(args.buf))", &[true]),
        // The pointer itself is read from kernel memory.
        (
            "kprobe:vfs_read",
            "str(uptr(args.file->f_path.dentry->d_name.name))",
            &[true, false, false],
        ),
        // Everything that is reached through a user pointer is in user memory.
        (
            "kprobe:vfs_read",
            "((struct file *)uptr(args.buf))->f_inode->i_ino",
            &[true, true],
        ),
        ("kprobe:vfs_read", "uptr(args.file)->f_flags", &[true]),
        ("kprobe:vfs_read", "uptr(args.file)->f_mode", &[true]),
        (
            "kprobe:vfs_read",
            "uptr(args.file)->f_path.dentry->d_iname",
            &[true, true],
        ),
        (
            "kprobe:vfs_read",
            "buf(uptr(args.file)->f_path.dentry->d_iname)",
            &[true, true],
        ),
        (
            "kprobe:vfs_read",
            "uptr(args.file)->f_path.dentry->d_name.name[2]",
            &[true, true, true],
        ),
        (
            "kprobe:vfs_read",
            "kptr(uptr(args.file)->f_inode)->i_ino",
            &[false, true],
        ),
        (
            "uprobe:/bin/fake:main",
            "((struct file *)uptr(args.arg0))->f_flags",
            &[true],
        ),
        (
            "uprobe:/bin/fake:main",
            "((struct file *)kaddr(\"init_task\"))->f_flags",
            &[false],
        ),
        (
            "uprobe:/bin/fake:main",
            "container_of(uptr(args.arg0), struct file, f_inode)->f_flags",
            &[true],
        ),
        // The pointer was read from user memory, and then cast.
        (
            "kprobe:vfs_read",
            "((struct inode *)uptr(args.file)->f_op)->i_ino",
            &[true, true],
        ),
        (
            "uprobe:/bin/fake:main",
            "((struct inode *)((struct file *)uptr(args.arg0))->f_op)->i_ino",
            &[true, true],
        ),
        (
            "tracepoint:syscalls:sys_enter_openat",
            "str(kptr(args.filename))",
            &[false],
        ),
    ] {
        let script = check_ok(&format!("{probe} {{ @[{text}] = count(); }}"));
        let mut found = Vec::new();
        spaces(first_key(&script), &mut found);
        assert_eq!(found, expected, "{text}");
    }
    // The address can also be used by itself.
    let script = check_ok("kprobe:vfs_read { @ = sum(uptr(args.count)); }");
    assert!(matches!(first_key(&script).kind, TypedExprKind::Arg { .. }));
    for (text, code) in [
        (
            "uprobe:/bin/fake:main { print(((struct file *)args.arg0)->f_flags); }",
            Code::Unsupported,
        ),
        (
            "kprobe:vfs_read { print(str(uptr())); }",
            Code::WrongArgCount,
        ),
        (
            "kprobe:vfs_read { print(str(uptr(comm))); }",
            Code::TypeMismatch,
        ),
        (
            "kprobe:vfs_read { print(uptr(args.count)->x); }",
            Code::Unsupported,
        ),
        ("BEGIN { print(str(kptr(1))); }", Code::Unsupported),
        // A handler doesn't treat a kept user pointer as one to kernel memory.
        (
            "pair x[tid] = kprobe:vfs_read with { f = uptr(args.file) } -> kretprobe:vfs_read
             x:end { print(x.f->f_flags); }",
            Code::Unsupported,
        ),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
    }
}

#[test]
fn checks_user_addresses() {
    let with_process = |text: &str, process| {
        let source = Source::new("-e", text).unwrap();
        let script = parse(&source).unwrap();
        check_with_params(&source, &script, &FakeTarget::new(), &[], process)
    };
    let script = check_ok(r#"uprobe:fake:main { @ = sum(uaddr("version")); }"#);
    assert_eq!(first_key(&script).kind, TypedExprKind::Int(0x404010));
    // This memory is known to belong to the process, so `uptr()` isn't needed.
    for text in [
        r#"usdt:/bin/fake:app:other { @[str(uaddr("version"))] = count(); }"#,
        r#"uprobe:fake:main { @[str(uaddr("version"))] = count(); }"#,
    ] {
        let script = check_ok(text);
        assert!(
            matches!(
                first_key(&script).kind,
                TypedExprKind::ReadStr { user: true, .. }
            ),
            "{text}"
        );
    }
    let other = r#"uprobe:/bin/other:main { @ = sum(uaddr("version")); }"#;
    let checked = with_process(other, Some(42)).unwrap();
    assert_eq!(
        first_key(&checked.script).kind,
        TypedExprKind::Int(0x5555_0000_4010)
    );
    let err = with_process(other, None).unwrap_err();
    assert_eq!(err.code, Code::ProbeUnverified);
    for (text, code) in [
        (
            r#"uprobe:fake:main { print(uaddr("nope")); }"#,
            Code::ProbeUnverified,
        ),
        (
            r#"uprobe:fake:main { print(uaddr(1)); }"#,
            Code::TypeMismatch,
        ),
        (
            r#"uprobe:/bin/*:main { print(uaddr("version")); }"#,
            Code::Unsupported,
        ),
        (
            r#"kprobe:vfs_read { print(uaddr("version")); }"#,
            Code::Unsupported,
        ),
        (r#"BEGIN { print(uaddr("version")); }"#, Code::Unsupported),
    ] {
        let err = check_err(text);
        assert_eq!(err.code, code, "{text}: {}", err.message);
    }
}

#[test]
fn declares_maps() {
    let script = check_ok(
        "let @start = lruhash(100); let @calls = percpuhash(200);
         kprobe:vfs_read { @start[tid] = nsecs; @calls[comm] = count(); @other[pid] = count(); }",
    );
    let declared: Vec<_> = script.maps.iter().map(|m| m.declared).collect();
    assert_eq!(
        declared,
        [
            Some((HashKind::LruHash, 100)),
            Some((HashKind::PerCpuHash, 200)),
            None
        ]
    );
    let checked = check_with(
        "let @unused = hash(1); BEGIN { exit(); }",
        &FakeTarget::new(),
    )
    .unwrap();
    assert_eq!(checked.warnings[0].code, Code::UnusedMap);
    assert!(checked.script.maps.is_empty());
}

#[test]
fn refuses_declarations_that_dont_fit_the_map() {
    for (text, code, message, note) in [
        (
            "let @a = lruhash(9); kprobe:vfs_read { @a[tid] = count(); }",
            Code::MapValueMismatch,
            "`@a` holds count(), which each CPU keeps apart, so it can't be a `lruhash`",
            "declare it with `percpulruhash(9)`",
        ),
        (
            "let @a = percpuhash(9); kprobe:vfs_read { @a[tid] = nsecs; }",
            Code::MapValueMismatch,
            "`@a` holds assigned values, which all CPUs share, so it can't be a `percpuhash`",
            "declare it with `hash(9)`",
        ),
        (
            "let @a = percpuhash(9); kprobe:vfs_read { @a = count(); }",
            Code::Unsupported,
            "`@a` has no key, so it holds one value and can't be sized",
            "it is first used on line 1",
        ),
        (
            "let @a = percpulruhash(9); kprobe:vfs_read { @a[kstack] = count(); }",
            Code::Unsupported,
            "`@a` has a stack in its key, so it can't evict entries",
            "declare it with `percpuhash(9)`",
        ),
    ] {
        let err = check_with(text, &FakeTarget::new()).unwrap_err();
        assert_eq!((err.code, err.message.as_str()), (code, message), "{text}");
        assert_eq!(err.notes[0], note, "{text}");
        assert_eq!(err.span.start, 0, "{text}");
    }
}

#[test]
fn loops_through_maps_in_userspace() {
    let script = check_ok(
        "kprobe:vfs_read { @calls[comm, pid] = count(); @stacks[kstack] = count(); }
         END {
             for ($comm, $pid, $n) in @calls {
                 if ($n < 10) { continue; }
                 printf(\"%s %d %d\", $comm, $pid, $n + @calls[$comm, $pid]);
             }
             for ($stack, $n) in @stacks { printf(\"%d\", $n); }
         }",
    );
    let [first, second] = &script.blocks[1].stmts[..] else {
        panic!("{:?}", script.blocks[1].stmts)
    };
    let TypedStmt::MapLoop {
        map, keys, value, ..
    } = first
    else {
        panic!("{first:?}")
    };
    assert_eq!((map.0, &keys[..], *value), (0, &[0, 1][..], 2));
    // Each loop has its own variable, although both call it `$n`.
    assert!(matches!(
        second,
        TypedStmt::MapLoop { map: MapId(1), keys, value: 4, .. } if keys[..] == [3]
    ));
    assert_eq!(
        script.blocks[1].var_types[..3],
        [Type::Str { len: COMM_LEN }, Type::U64, Type::U64]
    );
}

#[test]
fn traces_bpf_programs() {
    let checked = check_ok(
        "fentry:bpf:xdp_filter { @[probe, func] = count(); }
        fexit:bpf:7:* { @n = count(); }",
    );
    let names: Vec<String> = checked
        .blocks
        .iter()
        .flat_map(|b| &b.attach)
        .map(AttachPoint::name)
        .collect();
    assert_eq!(
        names,
        [
            "fentry:bpf:7:xdp_filter",
            "fentry:bpf:9:xdp_filter",
            "fexit:bpf:7:xdp_filter",
            "fexit:bpf:7:parse_header",
        ]
    );
}

#[test]
fn refuses_bpf_programs_it_cant_trace() {
    for (script, code, message) in [
        (
            "fentry:bpf:nope { }",
            Code::ProbeNotFound,
            "no BPF program loaded",
        ),
        (
            "fentry:bpf:9:parse_header { }",
            Code::ProbeNotFound,
            "no BPF program loaded",
        ),
        (
            "fentry:bpf:x:y { }",
            Code::InvalidProbe,
            "isn't a valid fentry of a BPF program",
        ),
        (
            "fentry:bpf:xdp_filter { @ = sum(args.ctx); }",
            Code::ProbeUnverified,
            "a BPF program's arguments",
        ),
        (
            "fexit:bpf:xdp_filter { @ = sum(retval); }",
            Code::Unsupported,
            "a BPF program's return value",
        ),
    ] {
        let err = check_err(script);
        assert_eq!(err.code, code, "{script}: {}", err.message);
        assert!(err.message.contains(message), "{script}: {}", err.message);
    }
}

#[test]
fn keeps_a_time_series() {
    let script = check_ok(
        "kprobe:vfs_read {
            @last = tseries(args.count, 100ms, 20);
            @min[comm] = tseries(-1, 1s, 60, \"min\");
        }",
    );
    let names: Vec<String> = script.maps.iter().map(|m| m.value.name()).collect();
    assert_eq!(
        names,
        [
            "tseries(uint, 100000000, 20, last)",
            "tseries(int, 1000000000, 60, min)"
        ]
    );
    // The values of a series are divided, unlike the counts of a histogram.
    check_ok("kprobe:vfs_read { @t = tseries(1, 1s, 5); } END { normalize(@t, 2); }");
}

#[test]
fn refuses_a_time_series_with_bad_limits() {
    for (body, message) in [
        ("@ = tseries(pid, 1s)", "takes a value, then the interval"),
        ("@ = tseries(pid, 100, 5)", "at least 1ms"),
        ("@ = tseries(pid, pid, 5)", "must be a constant"),
        ("@ = tseries(pid, 1s, 0)", "from 1 to 1000 intervals"),
        ("@ = tseries(pid, 1s, 1001)", "from 1 to 1000 intervals"),
        ("@ = tseries(pid, 1s, 5, \"avg\")", "keeps the \"last\""),
        (
            "@ = tseries(pid, 1s, 5); @ = tseries(pid, 2s, 5)",
            "`tseries()`",
        ),
    ] {
        let err = check_err(&format!("kprobe:vfs_read {{ {body}; }}"));
        assert!(err.message.contains(message), "{body}: {}", err.message);
    }
    let err = check_err("kprobe:vfs_read { @t = tseries(1, 1s, 5); } END { print(@t + 1); }");
    assert!(err.message.contains("aren't one number"), "{}", err.message);
}

#[test]
fn errorf_and_warnf_say_where_they_are() {
    let checked = check_ok(
        "BEGIN { printf(\"a\"); }\nkprobe:vfs_read {\n  errorf(\"%d\", pid);\n  warnf(\"b\"); }",
    );
    let reports: Vec<_> = checked
        .formats
        .iter()
        .map(|f| f.report.as_ref().map(|r| (r.severity, r.line)))
        .collect();
    // Kernel blocks are checked before BEGIN.
    assert_eq!(
        reports,
        [
            Some((Severity::Error, 3)),
            Some((Severity::Warning, 4)),
            None
        ]
    );
    for (script, message) in [
        ("BEGIN { errorf(); }", "`errorf()` needs a format"),
        ("BEGIN { warnf(\"%d\", comm); }", ""),
        ("BEGIN { $x = warnf(\"a\"); }", "`warnf()` gives no value"),
    ] {
        let err = check_err(script);
        assert!(err.message.contains(message), "{}", err.message);
    }
}

#[test]
fn reads_the_numbers_of_stats() {
    let checked = check_ok(
        "kprobe:vfs_read { @s[pid] = stats(-1); @one = stats(pid); }
        END {
            print(@s[1].count);
            print(@one.total);
            for ($pid, $s) in @s { print($s.avg); }
        }",
    );
    let [
        TypedStmt::Printf { args: count, .. },
        TypedStmt::Printf { args: total, .. },
        TypedStmt::MapLoop { body, value, .. },
    ] = &checked.blocks[1].stmts[..]
    else {
        panic!("{:?}", checked.blocks[1].stmts);
    };
    let is_stat = |expr: &TypedExpr, wanted| matches!(expr.kind, TypedExprKind::MapStat { stat, .. } if stat == wanted);
    assert!(is_stat(&count[0], Stat::Count) && count[0].ty == Type::U64);
    assert!(is_stat(&total[0], Stat::Total) && total[0].ty == Type::U64);
    let TypedStmt::Printf { args: average, .. } = &body[0] else {
        panic!("{body:?}");
    };
    assert_eq!(average[0].ty, Type::I64);
    assert!(matches!(
        &average[0].kind,
        TypedExprKind::Element { tuple, index: 1 } if tuple.kind == TypedExprKind::Var(*value)
    ));
}

#[test]
fn refuses_stats_that_arent_there() {
    let maps = "kprobe:vfs_read { @s[pid] = stats(pid); @n[pid] = count(); }";
    for (block, message) in [
        ("END { print(@s[1].max); }", "have no `.max`, only"),
        ("END { printf(\"%d\", @s[1]); }", "read one with `.count`"),
        ("END { print(@n[1].count); }", "has no members"),
        ("END { for ($k, $v) in @s { print($v); } }", "`$v.total`"),
        ("END { for ($k, $v) in @s { print($v.0); } }", "`$v.total`"),
        (
            "END { for ($k, $v) in @n { print($v.count); } }",
            "has no members",
        ),
        (
            "kprobe:vfs_write { print(@s[1].count); }",
            "a probe can't read them",
        ),
    ] {
        let err = check_err(&format!("{maps} {block}"));
        assert!(err.message.contains(message), "{block}: {}", err.message);
    }
}

#[test]
fn refuses_loops_through_maps_that_dont_fit() {
    let maps = "kprobe:vfs_read { @n[comm, pid] = count(); @h[pid] = hist(pid); @one = count(); }";
    for (body, code, message) in [
        (
            "for ($k, $v) in @n {}",
            Code::WrongArgCount,
            "`@n`'s key is (a string of up to 16 bytes, an integer), so this needs 3 variables: one for each part of the key, then one for the value",
        ),
        (
            "for ($k, $v) in @h {}",
            Code::Unsupported,
            "`@h` holds `hist()` values, which aren't one number; `print()` shows them",
        ),
        (
            "for ($v) in @one {}",
            Code::Unsupported,
            "`@one` has no key, so it holds one value: use `@one` itself",
        ),
        (
            "for ($k, $v) in @no {}",
            Code::UnknownName,
            "unknown map `@no`",
        ),
        (
            "for ($k, $k, $v) in @n {}",
            Code::DuplicateName,
            "this loop already has a `$k`",
        ),
        (
            "$v = 1; for ($c, $p, $v) in @n {}",
            Code::TypeMismatch,
            "`$v` is already in use; name this one something else",
        ),
        (
            "for ($c, $p, $v) in @n { for ($d, $q, $w) in @n {} }",
            Code::Unsupported,
            "a loop through a map can't be inside another loop whose bounds aren't constants",
        ),
    ] {
        let err = check_err(&format!("{maps} END {{ {body} }}"));
        assert_eq!((err.code, err.message.as_str()), (code, message), "{body}");
    }
}

#[test]
fn loops_through_maps_in_probes() {
    let mut target = FakeTarget::new();
    target.bpf_loop = true;
    let check = |text: &str| check_with(text, &target).map(|c| c.script);
    // The type of the map's key, and how long its strings can get, is only
    // known further down.
    let script = check(
        "kprobe:vfs_write {
             for ($name, $ns) in @start { @seen[$name] = $ns; delete(@start[$name]); }
         }
         kprobe:vfs_read { @start[comm] = nsecs; @start[str(args.file->f_path.dentry->d_name.name)] = 1; }
         END { print(@seen); }",
    )
    .unwrap();
    let block = &script.blocks[0];
    assert!(
        matches!(&block.stmts[0], TypedStmt::MapLoop { body, .. } if body.len() == 2),
        "{:?}",
        block.stmts
    );
    let start = script.maps.iter().find(|m| m.display_name() == "@start");
    let name = start.unwrap().key[0];
    assert!(
        matches!(name, Type::Str { len } if len > COMM_LEN),
        "{name:?}"
    );
    assert_eq!(block.var_types[0], name);
    let seen = script.maps.iter().find(|m| m.display_name() == "@seen");
    assert_eq!(seen.unwrap().key[0], name);

    let maps = "kprobe:vfs_read { @a[pid, tid] = 1; @n[pid] = count(); @b[ntop(args.file->f_mode), pid] = 1; }";
    for (body, message) in [
        (
            "for ($p, $t, $v) in @a { @a[$p, $t] = 2; }",
            "a loop through `@a` can't assign to it",
        ),
        (
            "for ($p, $t, $v) in @a { if ($v) { delete(@a[$t, $p]); } }",
            "a loop through `@a` can't delete other entries of it",
        ),
        (
            "for ($p, $v) in @n { }",
            "`@n` holds `count()` values, which each CPU keeps apart, so a probe can't read them",
        ),
        ("for ($p, $v) in @none { }", "unknown map `@none`"),
    ] {
        let err = check(&format!("{maps} kprobe:vfs_write {{ {body} }}")).unwrap_err();
        assert_eq!(err.message, message, "{body}");
    }
    let err = check_err(&format!(
        "{maps} kprobe:vfs_write {{ for ($p, $t, $v) in @a {{ }} }}"
    ));
    assert_eq!(
        err.message,
        "a loop through a map in a probe needs Linux 5.13 or later"
    );
    // Each pass of the checker makes the strings longer, which makes the
    // strings in the maps longer.
    let err = check(
        "kprobe:vfs_read { @a[comm] = 1; }
         kprobe:vfs_write {
             for ($k, $v) in @a { @b[str_concat($k, \"-\")] = 1; }
             for ($k, $v) in @b { @a[str_concat($k, \"-\")] = 1; }
         }",
    )
    .unwrap_err();
    assert!(
        err.message.contains("ever longer strings"),
        "{}",
        err.message
    );
}

#[test]
fn errors_in_macros_name_their_uses() {
    let explained = |text: &str| {
        let source = Source::new("-e", text).unwrap();
        let script = parse(&source).unwrap();
        let err = check_with_params(&source, &script, &FakeTarget::new(), &[], None).unwrap_err();
        let at = source.line_col(err.span).0;
        (
            at,
            crate::syntax::macros::explain(&script.uses, &source, err),
        )
    };
    let macros = "macro inner(e) {\n    $t = e + 1; $t\n}\nmacro outer(e) {\n    inner(e) * 2\n}\n";
    // The macro is used twice, and only the second use is wrong.
    let (line, err) = explained(&format!(
        "{macros}kprobe:vfs_read {{\n@a = outer(pid);\n@b = outer(comm);\n}}"
    ));
    assert_eq!((line, err.code), (9, Code::TypeMismatch), "{err:?}");
    let (line, err) = explained(&format!(
        "{macros}kprobe:vfs_read {{\n@a = outer(pid);\n@b = outer($no);\n}}"
    ));
    assert_eq!(line, 9);
    assert_eq!(err.message, "`$no` is used before it is set");

    let (line, err) = explained(
        "macro inner() {\n    $t = $u; $u = 1; $t\n}\nmacro outer() {\n    inner() * 2\n}\nkprobe:vfs_read {\n@b = outer();\n}",
    );
    assert_eq!(line, 2);
    assert_eq!(err.message, "`$u` is used before it is set");
    assert_eq!(
        err.notes[err.notes.len() - 2..],
        [
            "in macro `inner`, used on line 5",
            "in macro `outer`, used on line 8"
        ]
    );
    let (line, err) = explained("macro two() {\n    2\n}\nkprobe:vfs_read {\nstr(two());\n}");
    assert_eq!(line, 5, "{err:?}");
}

#[test]
fn checks_macros_in_each_block_that_uses_them() {
    let script = check_ok(
        r#"macro time($since, unit, @into) {
    if ($since != 0) { @into[comm] = hist((nsecs - $since) / unit); }
}
macro is_big(size) { size > 65536 }

kprobe:vfs_read /is_big(args.count)/ { @start[tid] = nsecs; }
kretprobe:vfs_read {
    $since = @start[tid];
    time($since, 1000, @us);
    delete(@start[tid]);
}
"#,
    );
    assert_eq!(script.blocks.len(), 2);
    assert!(script.blocks[0].predicate.is_some());
    assert_eq!(script.blocks[1].stmts.len(), 3);
    assert!(script.maps.iter().any(|m| m.display_name() == "@us"));
}

// Handlers and pairs run in the order in which they are read, regardless of
// which files they are in.
#[test]
fn imported_blocks_run_where_they_are_imported() {
    let mut source = Source::new(
        "main.scry",
        "import \"lib.scry\";\nkprobe:vfs_read { @x = @x + 1; }\nr:end { @c = count(); }",
    )
    .unwrap();
    let padding = " ".repeat(500);
    let lib = format!("{padding}\npair r[tid] = kprobe:vfs_read -> kretprobe:vfs_read");
    source.add_file("lib.scry", lib).unwrap();
    let script = parse(&source).unwrap();
    let checked = check_with_params(&source, &script, &FakeTarget::new(), &[], None).unwrap();
    let blocks = &checked.script.blocks;
    assert!(matches!(blocks[0].stmts[0], TypedStmt::PairStart { .. }));
    assert!(matches!(blocks[1].stmts[0], TypedStmt::Update { .. }));
    assert!(matches!(blocks[2].stmts[0], TypedStmt::PairEnd { .. }));
}
