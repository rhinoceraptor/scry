use super::*;
use crate::protocol::Bucket;
use crate::syntax::parser::parse;
use crate::syntax::span::Source;
use crate::types;
use crate::types::target::EveryTracepoint;

fn compile_ok(text: &str) -> Compiled {
    let source = Source::new("-e", text).unwrap();
    let result = parse(&source)
        .and_then(|script| types::check(&source, &script, &EveryTracepoint))
        .and_then(|checked| compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)));
    result.unwrap_or_else(|d| panic!("{}", d.render(&source)))
}

#[test]
fn reads_ids_in_scrys_pid_namespace() {
    let text = "tracepoint:a:b { @[pid(curr_ns), tid(curr_ns), pid(init)] = count(); }";
    let source = Source::new("-e", text).unwrap();
    let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
    let calls = |namespace| {
        let compiled = compile(
            &checked.script,
            &Options {
                namespace,
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let listing = listing(&compiled.object.programs[0]);
        listing.matches("call bpf_get_ns_current_pid_tgid").count()
    };
    // In the initial namespace, these are the same as `pid` and `tid`.
    assert_eq!(calls(None), 0);
    assert_eq!(
        calls(Some(PidNamespace {
            dev: 4,
            ino: 0xf000_0001
        })),
        2
    );
}

#[test]
fn returns_from_one_pair_handler_only() {
    let length = |handlers: &str| {
        let compiled = compile_ok(&format!(
            "pair io[tid] = tracepoint:a:start -> tracepoint:a:end\n{handlers}"
        ));
        let end = compiled.object.programs.last().unwrap();
        listing(end).lines().count()
    };
    let one = length("io:end { return; }");
    let two = length("io:end { return; } io:end { @n = count(); }");
    assert!(two > one + 5, "{one} {two}");
    // The handler after an `exit()` can't be reached, so it isn't
    // generated.
    let exits = length("io:end { exit(); } io:end { @n = count(); }");
    assert_eq!(exits, length("io:end { exit(); }"));
}

#[test]
fn only_walks_kept_stacks_at_the_start() {
    let compiled = compile_ok("pair nested io[tid] = tracepoint:a:start with { k = kstack, u = ustack } -> tracepoint:a:end
            tracepoint:a:other { @[io[tid].u] = count(); }
            io:end { @us[io.k, io.u] = hist(io.ns); }");
    assert_eq!(compiled.pairs[0].value.size, 32);
    let programs = &compiled.object.programs;
    assert_eq!(
        listing(&programs[0]).matches("call bpf_get_stack").count(),
        2
    );
    for program in &programs[1..] {
        assert!(!listing(program).contains("call bpf_get_stack"));
    }
    assert!(
        compile_ok("pair io[tid] = tracepoint:a:start with { k = kstack } -> tracepoint:a:end")
            .stacks
            .is_some()
    );
}

#[test]
fn keeps_the_program_image_with_user_stacks_and_addresses() {
    let text = "tracepoint:sched:sched_switch { @[ustack, usym(0x1000)] = count(); }";
    let source = Source::new("-e", text).unwrap();
    let mut script = parse(&source)
        .and_then(|script| types::check(&source, &script, &EveryTracepoint))
        .unwrap()
        .script;
    let stores = |script: &TypedScript| {
        let compiled = compile(script, &Options::new(DEFAULT_MAP_ENTRIES)).unwrap();
        let listing = listing(&compiled.object.programs[0]);
        listing.matches("*(u32 *)(r7").count()
    };
    assert_eq!(stores(&script), 0);
    script.image = Some(TypedExpr {
        kind: TypedExprKind::Int(7),
        ty: Type::U64,
        span: Span::new(0, 0),
    });
    // Over the upper half of the process ID after each.
    assert_eq!(stores(&script), 2);
}

#[test]
fn reads_user_stacks_by_build_id_when_asked() {
    let text = "tracepoint:sched:sched_switch { @[kstack, ustack] = count(); }";
    let source = Source::new("-e", text).unwrap();
    let checked = parse(&source)
        .and_then(|script| types::check(&source, &script, &EveryTracepoint))
        .unwrap();
    let compiled = compile(
        &checked.script,
        &Options {
            build_ids: true,
            ..Options::new(DEFAULT_MAP_ENTRIES)
        },
    )
    .unwrap();
    assert!(compiled.build_ids);
    let def = &compiled.object.maps[compiled.stacks.unwrap().0];
    assert_eq!(def.value_size, 32 * 127);
    let listing = listing(&compiled.object.programs[0]);
    // The kernel stack's size and flags, then the user stack's.
    assert!(listing.contains("r3 = 1016\n"), "{listing}");
    assert!(listing.contains("r3 = 4064\n"), "{listing}");
    assert!(
        listing.contains(&format!("r4 = {}\n", (1 << 8) | (1 << 11))),
        "{listing}"
    );

    // Kernel stacks alone don't need it.
    let source = Source::new("-e", "tracepoint:a:b { @[kstack] = count(); }").unwrap();
    let checked = parse(&source)
        .and_then(|script| types::check(&source, &script, &EveryTracepoint))
        .unwrap();
    let compiled = compile(
        &checked.script,
        &Options {
            build_ids: true,
            ..Options::new(DEFAULT_MAP_ENTRIES)
        },
    )
    .unwrap();
    assert!(!compiled.build_ids);
}

#[test]
fn keeps_stacks_in_a_stack_map() {
    let compiled = compile_ok("tracepoint:sched:sched_switch { @[ustack] = count(); }");
    let stacks = compiled.stacks.expect("a stack map");
    let def = &compiled.object.maps[stacks.0];
    assert_eq!(
        (def.kind, def.key_size, def.value_size),
        (MapType::Hash, 8, 8 * 127)
    );
    assert_eq!(def.max_entries, DEFAULT_MAP_ENTRIES);
    let listing = listing(&compiled.object.programs[0]);
    assert!(listing.contains("call bpf_get_stack"), "{listing}");
    assert!(
        compile_ok("tracepoint:sched:sched_switch { @[comm] = count(); }")
            .stacks
            .is_none()
    );
}

// Disassembles the program and its callbacks, one instruction per line,
// with slot numbers as in the verifier's log.
fn listing(program: &Program) -> String {
    let mut out = String::new();
    let mut slot = 0;
    for (insn, _) in program.linked() {
        out.push_str(&format!("{slot:>3}: {insn}\n"));
        slot += insn.slots();
    }
    out
}

// Null and error pointers are never passed to the helper.
#[test]
fn checks_the_pointer_socket_cookie_follows() {
    let text = "fentry:inet_sendmsg { @[socket_cookie(args.sock->sk)] = count(); }";
    let source = Source::new("-e", text).unwrap();
    let checked = types::check(
        &source,
        &parse(&source).unwrap(),
        &crate::types::target::FakeKernel { bpf_loop: true },
    )
    .unwrap();
    let compiled = compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)).unwrap();
    let program = &compiled.object.programs[0];
    let lines: Vec<String> = program.insns.iter().map(|i| i.to_string()).collect();
    let call = lines
        .iter()
        .position(|l| l == "call bpf_get_socket_cookie")
        .unwrap();
    assert_eq!(
        lines[call - 4..=call + 2],
        [
            "r1 = *(u64 *)(r6 + 0)",
            "r1 = *(u64 *)(r1 + 24)",
            "if r1 == 0 goto +3",
            "if r1 >= -4095 goto +2",
            "call bpf_get_socket_cookie",
            "goto +1",
            "r0 = 0",
        ]
    );
}

#[test]
fn runs_long_loops_as_callbacks() {
    let text = "tracepoint:a:b { for $i in 0..args.a { @n = count(); if ($i == 3) { break; } } }";
    let source = Source::new("-e", text).unwrap();
    let checked = types::check(
        &source,
        &parse(&source).unwrap(),
        &crate::types::target::FakeKernel { bpf_loop: true },
    )
    .unwrap();
    let compiled = compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)).unwrap();
    let program = &compiled.object.programs[0];
    assert_eq!(program.callbacks.len(), 1);
    let listing = listing(program);
    assert!(listing.contains("r2 = callback#0 ll"), "{listing}");
    assert!(listing.contains("call bpf_loop"), "{listing}");
    // The callback reloads the context and scratch pointers. For `break`,
    // it sets the flag on the program's stack and returns 1.
    let callback = &program.callbacks[0];
    let lines: Vec<String> = callback.insns.iter().map(|i| i.to_string()).collect();
    assert_eq!(
        lines[..3],
        [
            "*(u64 *)(r10 - 32) = r2",
            "r6 = *(u64 *)(r2 + 0)",
            "*(u32 *)(r10 - 8) = 0",
        ],
        "{listing}"
    );
    assert!(
        lines.iter().any(|l| l == "*(u64 *)(r1 + 8) = 1"),
        "{listing}"
    );
    assert_eq!(callback.insns.last(), Some(&Insn::Exit));
}

// Linux 6.8 adds the stack of a `bpf_loop` callback to its program's, each
// rounded up to 32 bytes, and refuses a total of more than 512 bytes.
#[test]
fn keeps_a_program_and_its_callbacks_within_one_stack() {
    // Use the stack that scry gives scripts, because the frames of a debug
    // build are large.
    crate::syntax::on_script_stack(keeps_within_one_stack).unwrap();
}

fn keeps_within_one_stack() {
    // `pid + (pid + (...))` keeps n temporaries at once. With the update
    // slot above them, that takes 24 + 8n bytes.
    let compile_nested = |n: usize| {
        let expr = (0..n).fold("pid".to_string(), |acc, _| format!("pid + ({acc})"));
        let text =
            format!("tracepoint:a:b /({expr}) > 0/ {{ for $i in 0..pid {{ @c = count(); }} }}");
        let source = Source::new("-e", text).unwrap();
        let checked = types::check(
            &source,
            &parse(&source).unwrap(),
            &crate::types::target::FakeKernel { bpf_loop: true },
        )
        .unwrap();
        compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES))
    };
    // 480 bytes for the program, and 32 for the callback.
    let compiled = compile_nested(57).unwrap();
    assert_eq!(compiled.object.programs[0].callbacks.len(), 1);
    // 488 bytes, rounded up to 512, and 32.
    let err = compile_nested(58).unwrap_err();
    assert_eq!(err.code, Code::ExpressionTooComplex);
    assert_eq!(
        err.message,
        "this probe needs 544 bytes of stack with its loop bodies, over the limit of 512"
    );
}

#[test]
fn compiles_the_milestone_one_script() {
    let compiled =
        compile_ok("tracepoint:raw_syscalls:sys_enter /pid != 0/ { @[comm] = count(); }");
    assert_eq!(
        listing(&compiled.object.programs[0]),
        "  0: r6 = r1
  1: *(u32 *)(r10 - 8) = 0
  2: r1 = map#2 ll
  4: r2 = r10
  5: r2 += -8
  6: call bpf_map_lookup_elem
  7: if r0 == 0 goto +45
  8: r7 = r0
  9: call bpf_get_current_pid_tgid
 10: r0 >>= 32
 11: *(u64 *)(r10 - 32) = r0
 12: r0 = 0
 13: r1 = *(u64 *)(r10 - 32)
 14: r2 = r0
 15: r0 = 1
 16: if r1 != r2 goto +1
 17: r0 = 0
 18: if r0 == 0 goto +34
 19: *(u64 *)(r7 + 0) = 0
 20: *(u64 *)(r7 + 8) = 0
 21: r1 = r7
 22: r1 += 0
 23: r2 = 16
 24: call bpf_get_current_comm
 25: r1 = map#0 ll
 27: r2 = r7
 28: call bpf_map_lookup_elem
 29: if r0 == 0 goto +4
 30: r1 = *(u64 *)(r0 + 0)
 31: r1 += 1
 32: *(u64 *)(r0 + 0) = r1
 33: goto +19
 34: *(u64 *)(r10 - 24) = 1
 35: r1 = map#0 ll
 37: r2 = r7
 38: r3 = r10
 39: r3 += -24
 40: r4 = 0
 41: call bpf_map_update_elem
 42: if r0 == 0 goto +10
 43: *(u32 *)(r10 - 8) = 0
 44: r1 = map#1 ll
 46: r2 = r10
 47: r2 += -8
 48: call bpf_map_lookup_elem
 49: if r0 == 0 goto +3
 50: r1 = *(u64 *)(r0 + 0)
 51: r1 += 1
 52: *(u64 *)(r0 + 0) = r1
 53: r0 = 0
 54: exit
"
    );
}

#[test]
fn lays_out_the_maps() {
    let compiled = compile_ok(
        "tracepoint:a:b { @[comm] = count(); @n[pid, comm, tid] = count(); @total = count(); }",
    );
    let defs: Vec<_> = compiled
        .object
        .maps
        .iter()
        .map(|d| {
            (
                d.name.as_str(),
                d.kind,
                d.key_size,
                d.value_size,
                d.max_entries,
            )
        })
        .collect();
    assert_eq!(
        defs,
        [
            ("m0", MapType::PerCpuHash, 16, 8, DEFAULT_MAP_ENTRIES),
            ("m1", MapType::PerCpuHash, 32, 8, DEFAULT_MAP_ENTRIES),
            ("m2", MapType::PerCpuArray, 4, 8, 1),
            // One counter per map, then lost events, then loops that
            // reached their limit.
            ("errors", MapType::PerCpuArray, 4, 8, 5),
            ("scratch", MapType::PerCpuArray, 4, 32, 1),
        ]
    );
    assert_eq!(
        compiled.maps[1].key.fields,
        [(Type::U64, 0), (Type::Str { len: 16 }, 8), (Type::U64, 24)]
    );
    assert_eq!(compiled.errors, MapId(3));
}

#[test]
fn keyless_maps_skip_the_scratch_buffer() {
    let compiled = compile_ok("tracepoint:a:b { @total = count(); }");
    let text = listing(&compiled.object.programs[0]);
    assert!(!text.contains("r7"), "{text}");
    assert!(!text.contains("bpf_map_update_elem"), "{text}");
}

#[test]
fn loops_through_maps_with_a_callback() {
    let compile_for = |text: &str| {
        let source = Source::new("-e", text).unwrap();
        let target = crate::types::target::FakeKernel { bpf_loop: true };
        parse(&source)
            .and_then(|script| types::check(&source, &script, &target))
            .and_then(|checked| compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)))
    };
    let text = "kprobe:vfs_read { @a[comm, tid] = 1; }
             kprobe:vfs_write { for ($c, $t, $v) in @a { if ($v == 1) { delete(@a[$c, $t]); } } }";
    let compiled = compile_for(text).unwrap();
    let program = &compiled.object.programs[1];
    assert_eq!(program.callbacks.len(), 1);
    assert_eq!(program.callbacks[0].kind, CallbackKind::MapElement);
    let calls = |insns: &[Insn], helper| {
        let call = Insn::Call(helper);
        insns.iter().filter(|i| **i == call).count()
    };
    assert_eq!(calls(&program.insns, BpfHelperFunction::ForEachMapElem), 1);
    let body = &program.callbacks[0].insns;
    assert_eq!(calls(body, BpfHelperFunction::MapDeleteElem), 1);

    // A probe has to get through the whole map.
    let err = compile_for(&format!("let @a = hash(10001); {text}")).unwrap_err();
    assert_eq!(
        err.message,
        "`@a` can hold 10001 entries, but a loop in a probe goes through at most 10000"
    );
    compile_for(&format!("let @a = lruhash(10000); {text}")).unwrap();
}

#[test]
fn makes_maps_as_declared() {
    let compiled = compile_ok(
        "let @seen = lruhash(10); let @n = percpulruhash(20); let @s = percpuhash(9000);
             kprobe:vfs_read {
                 @seen[tid] = 1; @n[tid] = count(); @s[kstack] = count(); @other[tid] = 1;
                 delete(@seen[tid]);
             }",
    );
    let map = |name: &str| {
        let map = compiled.object.maps.iter().find(|m| m.name == name);
        map.map(|m| (m.kind, m.max_entries)).unwrap()
    };
    assert_eq!(map("m0"), (MapType::LruHash, 10));
    assert_eq!(map("m1"), (MapType::LruPerCpuHash, 20));
    assert_eq!(map("m2"), (MapType::PerCpuHash, 9000));
    assert_eq!(map("m3"), (MapType::Hash, DEFAULT_MAP_ENTRIES));
    // Room for every stack in the largest map that has stacks.
    assert_eq!(map("stacks"), (MapType::Hash, 9000));
    // Counters for four maps, lost events and loops that reached their
    // limit, then the stored keys of the two maps that evict entries.
    assert_eq!(map("errors"), (MapType::PerCpuArray, 8));
    let stored: Vec<_> = compiled.maps.iter().map(|m| m.stored).collect();
    assert_eq!(stored, [Some(6), Some(7), None, None]);
}

#[test]
fn deletes_keyless_maps_and_histograms() {
    let compiled = compile_ok(
        "tracepoint:a:b { @total = count(); @h[pid] = hist(pid); }\ntracepoint:c:d { delete(@total); delete(@h[1]); }",
    );
    // A map with no key that is deleted from is a hash with a key of 8
    // zero bytes.
    let total = &compiled.object.maps[0];
    assert_eq!((total.kind, total.key_size), (MapType::PerCpuHash, 8));
    let deletes = |program: &Program| {
        program
            .insns
            .iter()
            .filter(|i| matches!(i, Insn::Call(BpfHelperFunction::MapDeleteElem)))
            .count()
    };
    // One for @total, then one for each of the histogram's 66 buckets.
    assert_eq!(deletes(&compiled.object.programs[1]), 1 + 66);
}

#[test]
fn makes_one_program_per_block() {
    let compiled = compile_ok(
        "tracepoint:a:b, tracepoint:c:d { @ = count() }\ntracepoint:e:f { @ = count() }",
    );
    let programs = &compiled.object.programs;
    let names: Vec<_> = programs.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["p0", "p1"]);
    assert_eq!(programs[0].attach.len(), 2);
    assert_eq!(compiled.object.maps.len(), 3, "both blocks share @");
}

#[test]
fn gives_every_instruction_a_span() {
    let text = "tracepoint:a:b /pid > 1 && tid < 2/ { @[comm, pid] = count(); }";
    let compiled = compile_ok(text);
    let program = &compiled.object.programs[0];
    assert_eq!(program.spans.len(), program.insns.len());
    let covered: Vec<_> = program
        .insns
        .iter()
        .zip(&program.spans)
        .filter(|(insn, _)| matches!(insn, Insn::Call(BpfHelperFunction::GetCurrentComm)))
        .map(|(_, span)| &text[span.range()])
        .collect();
    assert_eq!(covered, ["comm"]);
}

#[test]
fn loads_constants_by_size() {
    let text = |n: &str| {
        let compiled = compile_ok(&format!("tracepoint:a:b /{n}/ {{ }}"));
        listing(&compiled.object.programs[0])
    };
    assert!(text("2147483647").contains("r0 = 2147483647\n"));
    assert!(text("2147483648").contains("r0 = 0x80000000 ll\n"));
    assert!(text("0xffffffffffffffff").contains("r0 = -1\n"));
    assert!(text("0xffffffff80000000").contains("r0 = -2147483648\n"));
}

#[test]
fn short_circuits_logical_operators() {
    let compiled = compile_ok("tracepoint:a:b /pid && tid/ { }");
    let text = listing(&compiled.object.programs[0]);
    assert_eq!(text.matches("call bpf_get_current_pid_tgid").count(), 2);
    assert!(text.contains("if r0 == 0 goto"), "{text}");
}

#[test]
fn compares_and_shifts_by_signedness() {
    let unsigned = listing(
        &compile_ok("tracepoint:a:b /pid < tid && pid >> 1/ { }")
            .object
            .programs[0],
    );
    assert!(unsigned.contains("if r1 < r2 goto"), "{unsigned}");
    assert!(unsigned.contains("r1 >>= r0"), "{unsigned}");
    let signed = listing(
        &compile_ok("tracepoint:a:b /pid < -1 && -pid >> 1/ { }")
            .object
            .programs[0],
    );
    assert!(signed.contains("if r1 s< r2 goto"), "{signed}");
    assert!(signed.contains("r1 s>>= r0"), "{signed}");
}

#[test]
fn keeps_scratch_variables_after_keys_and_records() {
    let compiled = compile_ok(
        "tracepoint:a:b { $x = args.a; $s = comm; @[$s, $x] = count(); printf(\"%s\", $s); }",
    );
    let scratch = compiled
        .object
        .maps
        .iter()
        .find(|d| d.name == "scratch")
        .unwrap();
    // A 24-byte key, a 24-byte record, then 8 bytes for `$x` and 16 for
    // `$s`.
    assert_eq!(scratch.value_size, 24 + 8 + 16);
    let listing = listing(&compiled.object.programs[0]);
    assert!(listing.contains("*(u64 *)(r7 + 24) = r0"), "{listing}");
    // `$s` is zeroed, filled by bpf_get_current_comm, then copied into
    // the key a word at a time.
    assert!(listing.contains("*(u64 *)(r7 + 32) = 0"), "{listing}");
    assert!(listing.contains("*(u64 *)(r7 + 40) = 0"), "{listing}");
    assert!(listing.contains("r0 = *(u64 *)(r7 + 40)"), "{listing}");
    assert!(listing.contains("r0 = *(u64 *)(r7 + 24)"), "{listing}");
}

#[test]
fn leaves_out_excluded_processes_first() {
    let source = Source::new("-e", "tracepoint:a:b { @n = count(); }").unwrap();
    let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
    let exclude = [4242, 77].map(|pid| Process {
        pid,
        name: Vec::new(),
    });
    let compiled = compile(
        &checked.script,
        &Options {
            exclude: &exclude,
            ..Options::new(DEFAULT_MAP_ENTRIES)
        },
    )
    .unwrap();
    let text = listing(&compiled.object.programs[0]);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[1].contains("call"), "{text}");
    assert!(lines[2].contains(">>= 32"), "{text}");
    assert!(
        lines[3].contains("== 4242") && lines[4].contains("== 77"),
        "{text}"
    );
    assert_eq!(compiled.excluded, exclude);
    let plain = listing(
        &compile_ok("tracepoint:a:b { @n = count(); }")
            .object
            .programs[0],
    );
    assert!(!plain.lines().nth(1).unwrap().contains("call"), "{plain}");
}

#[test]
fn truncates_char_arrays_at_the_nul() {
    let compiled = compile_ok("tracepoint:a:b { @[args.name] = count(); }");
    let listing = listing(&compiled.object.programs[0]);
    // `char name[13]` takes two words, each checked for a zero byte.
    assert_eq!(
        listing.matches("0x8080808080808080").count(),
        2,
        "{listing}"
    );
}

#[test]
fn compares_strings_a_word_at_a_time() {
    let compiled = compile_ok(r#"tracepoint:a:b /comm == "systemd-journal"/ { @n = count(); }"#);
    let text = listing(&compiled.object.programs[0]);
    // Two words of `comm` (16 bytes) are compared with the literal's,
    // including its NUL: "systemd-" and "journal\0".
    assert!(
        text.contains(&format!("{:#x}", u64::from_le_bytes(*b"systemd-"))),
        "{text}"
    );
    assert!(
        text.contains(&format!("{:#x}", u64::from_le_bytes(*b"journal\0"))),
        "{text}"
    );
    assert_eq!(text.matches("if r1 != r2").count(), 2, "{text}");
    // Scratch holds an 8-byte record header, then the comparison area.
    let scratch = compiled
        .object
        .maps
        .iter()
        .find(|d| d.name == "scratch")
        .unwrap();
    assert_eq!(
        scratch.value_size,
        RECORD_HEADER_SIZE + layout::COMPARE_AREA
    );

    // The result is known at compile time for two literals, or for a
    // literal that is too long to match.
    for (predicate, result) in [
        (r#""ab" == "ab""#, 1),
        (r#""ab" != "ab""#, 0),
        (r#""ab" == "abc""#, 0),
        (r#"comm == "a-name-of-16-chars""#, 0),
    ] {
        let compiled = compile_ok(&format!("tracepoint:a:b /{predicate}/ {{ @n = count(); }}"));
        let text = listing(&compiled.object.programs[0]);
        assert!(!text.contains("if r1 != r2"), "{predicate}: {text}");
        assert!(
            text.contains(&format!("r0 = {result}\n")),
            "{predicate}: {text}"
        );
    }
}

#[test]
fn buckets_values_by_powers_of_two() {
    let cases = [
        (0, false, 1),
        (1, false, 2),
        (2, false, 3),
        (3, false, 3),
        (4, false, 4),
        (1023, false, 11),
        (1024, false, 12),
        (u64::MAX, false, 65),
        (u64::MAX, true, 0),
        (-5i64 as u64, true, 0),
        (i64::MAX as u64, true, 64),
    ];
    for (value, signed, bucket) in cases {
        assert_eq!(hist_bucket(value, signed), bucket, "{value} {signed}");
        if bucket > 0 {
            let (min, max) = Bucket {
                index: bucket,
                count: 1,
            }
            .range();
            assert!(min <= i128::from(value) && i128::from(value) <= max);
        }
    }
}

#[test]
fn keys_histograms_by_bucket() {
    let compiled = compile_ok(
        "tracepoint:raw_syscalls:sys_enter { @h = hist(pid); @k[comm] = hist(args.a); }",
    );
    assert!(compiled.maps.iter().all(CompiledMap::has_buckets));
    assert_eq!(compiled.maps[0].kernel_key_size(), 8);
    assert_eq!(compiled.maps[1].kernel_key_size(), 24);
    let listing = listing(&compiled.object.programs[0]);
    // Each histogram takes six halving steps for floor(log2), and the
    // bucket is stored after the key.
    assert_eq!(listing.matches("r2 >>= 32").count(), 2, "{listing}");
    assert!(listing.contains("*(u64 *)(r7 + 0) = r0"), "{listing}");
    assert!(listing.contains("*(u64 *)(r7 + 16) = r0"), "{listing}");

    let text = format!(
        "tracepoint:a:b {{ @[{}] = hist(1); }}",
        ["comm"; 8].join(", ")
    );
    let source = Source::new("-e", &text).unwrap();
    let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
    let err = compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)).unwrap_err();
    assert_eq!(err.code, Code::MapKeyTooLarge);
    assert!(err.message.contains("136 bytes"), "{}", err.message);

    // Scratch holds the key and the bucket.
    let scratch = |compiled: &Compiled| {
        let def = compiled.object.maps.iter().find(|d| d.name == "scratch");
        def.unwrap().value_size
    };
    assert_eq!(
        scratch(&compile_ok("tracepoint:a:b { @[tid] = hist(1); }")),
        16
    );
}

#[test]
fn reads_the_latest_open_start() {
    let compiled = compile_ok(
        "pair nested r[tid] = tracepoint:a:b with { n = pid } -> tracepoint:a:c
             tracepoint:a:d { @ = r[tid].n; }",
    );
    let text = listing(compiled.object.programs.last().unwrap());
    // The top of the stack, its count checked as an unsigned bound.
    assert!(text.contains("r1 -= 1"), "{text}");
    assert!(
        text.contains(&format!("if r1 >= {MAX_NESTING} goto")),
        "{text}"
    );
    assert!(text.contains("r1 *= 16"), "{text}");
    assert!(text.contains("r0 += r1"), "{text}");
    // The kept value is after the start time.
    assert!(text.contains("r0 = *(u64 *)(r0 + 8)"), "{text}");
}

#[test]
fn keeps_strings_after_their_keys() {
    let compiled =
        compile_ok("tracepoint:a:b { @s[tid] = comm; @t = @s[tid]; printf(\"%s\", @s[tid]); }");
    // A map of strings with no key is a hash with a key of 8 zero bytes.
    assert!(!compiled.maps[1].is_array());
    assert_eq!(compiled.maps[1].kernel_key_size(), 8);
    let def = |name: &str| {
        compiled
            .object
            .maps
            .iter()
            .find(|d| d.name == name)
            .unwrap()
    };
    assert_eq!(def("m0").value_size, 16);
    let text = listing(&compiled.object.programs[0]);
    // The value, `comm`, is built after the 8-byte key, and the update
    // uses it from there.
    assert!(
        text.contains("r1 += 8\n") || text.contains("r1 += 8"),
        "{text}"
    );
    assert!(text.contains("r3 += 8"), "{text}");
    // A read copies the map's two words.
    assert_eq!(text.matches("r1 = *(u64 *)(r0 + 8)").count(), 2, "{text}");
}

#[test]
fn builds_nested_read_keys_in_their_own_areas() {
    let scratch = |compiled: &Compiled| {
        let def = compiled.object.maps.iter().find(|d| d.name == "scratch");
        def.unwrap().value_size
    };
    let one = compile_ok("tracepoint:a:b { @x[tid] = 1; @y = @x[tid]; }");
    let two = compile_ok("tracepoint:a:b { @x[tid] = 1; @y = @x[@x[tid]]; }");
    // One more 8-byte key area.
    assert_eq!(scratch(&two), scratch(&one) + 8);
    let text = listing(&two.object.programs[0]);
    // The outer key is in the first area and the inner one in the next.
    // The result of the inner read is stored in the outer key.
    let base = scratch(&one) as usize - 8;
    let inner = format!("*(u64 *)(r7 + {}) = r0", base + 8);
    let outer = format!("*(u64 *)(r7 + {base}) = r0");
    let (inner_at, outer_at) = (text.find(&inner), text.rfind(&outer));
    assert!(inner_at.is_some() && outer_at > inner_at, "{text}");

    let source_text = "tracepoint:a:b { @x[tid] = 1; @y = @x[@x[@x[@x[@x[tid]]]]]; }";
    let source = Source::new("-e", source_text).unwrap();
    let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
    let err = compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)).unwrap_err();
    assert_eq!(err.code, Code::ExpressionTooComplex);
    assert!(err.message.contains("nested 5 deep"), "{}", err.message);
}

#[test]
fn finds_log_linear_buckets_with_a_tree() {
    // Bounds 1, 2, 4, 6, 8 and 10: buckets 0 to 6.
    let compiled = compile_ok("tracepoint:a:b { @ = llhist(pid, 10, 0, 0, 5); }");
    let text = listing(&compiled.object.programs[0]);
    let tree = text
        .lines()
        .skip_while(|line| !line.contains("r1 = *(u64 *)(r10 - 24)"))
        .skip(1)
        .take_while(|line| !line.contains("*(u64 *)(r7 + 0) = r0"))
        .map(|line| line.split_once(": ").unwrap().1)
        .collect::<Vec<_>>();
    // Compare with bound 4 first, then with 1 and 2 below it, or 8, 6 and
    // 10 above it. Every leaf except the last jumps to the store after the
    // tree.
    assert_eq!(
        tree,
        [
            "r2 = 4",
            "if r1 >= r2 goto +10",
            "r2 = 1",
            "if r1 >= r2 goto +2",
            "r0 = 0",
            "goto +19",
            "r2 = 2",
            "if r1 >= r2 goto +2",
            "r0 = 1",
            "goto +15",
            "r0 = 2",
            "goto +13",
            "r2 = 8",
            "if r1 >= r2 goto +6",
            "r2 = 6",
            "if r1 >= r2 goto +2",
            "r0 = 3",
            "goto +7",
            "r0 = 4",
            "goto +5",
            "r2 = 10",
            "if r1 >= r2 goto +2",
            "r0 = 5",
            "goto +1",
            "r0 = 6",
        ]
    );
    // A signed value is compared as signed, so negative values go in
    // bucket 0.
    let signed = compile_ok("tracepoint:a:b { @ = llhist(pid - 5, 10, 0, 0, 5); }");
    assert!(listing(&signed.object.programs[0]).contains("if r1 s>= r2 goto +10"));
}

#[test]
fn emulates_signed_division() {
    let program = &compile_ok("tracepoint:a:b /pid / -2/ { }").object.programs[0];
    let text = listing(program);
    // r1 = pid, r0 = -2 at this point.
    let division = text
        .lines()
        .skip_while(|line| !line.contains("r1 = *(u64 *)(r10 - 32)"))
        .skip(1)
        .take(11)
        .map(|line| line.split_once(": ").unwrap().1)
        .collect::<Vec<_>>();
    assert_eq!(
        division,
        [
            "r2 = 0",
            "if r1 s>= 0 goto +2",
            "r1 = -r1",
            "r2 ^= 1",
            "if r0 s>= 0 goto +2",
            "r0 = -r0",
            "r2 ^= 1",
            "r1 /= r0",
            "if r2 == 0 goto +1",
            "r1 = -r1",
            "r0 = r1",
        ],
        "{text}"
    );
    // The sign of a remainder only depends on the dividend.
    let text = listing(&compile_ok("tracepoint:a:b /pid % -2/ { }").object.programs[0]);
    assert_eq!(text.matches("r2 ^= 1").count(), 1, "{text}");
    assert!(text.contains("r1 %= r0"), "{text}");
}

#[test]
fn sends_printf_and_exit_through_the_ring_buffer() {
    let compiled =
        compile_ok(r#"tracepoint:a:b { printf("%d %s\n", pid, comm); exit(); @x = count(); }"#);
    let ring = compiled.ring.expect("a ring buffer");
    assert_eq!(compiled.object.maps[ring.0].kind, MapType::RingBuf);
    assert_eq!(compiled.object.maps[ring.0].max_entries, RING_BUFFER_SIZE);
    assert_eq!(compiled.formats[0].text, "%d %s\n");
    assert_eq!(compiled.formats[0].args.size, 24);
    let text = listing(&compiled.object.programs[0]);
    let body: Vec<&str> = text
        .lines()
        .map(|line| line.split_once(": ").unwrap().1)
        .collect();
    // The record: zeroed, pid at 8, comm at 16, then the header.
    let start = body
        .iter()
        .position(|l| *l == "*(u64 *)(r7 + 0) = 0")
        .unwrap();
    assert_eq!(
        body[start..start + 20],
        [
            "*(u64 *)(r7 + 0) = 0",
            "*(u64 *)(r7 + 8) = 0",
            "*(u64 *)(r7 + 16) = 0",
            "*(u64 *)(r7 + 24) = 0",
            "call bpf_get_current_pid_tgid",
            "r0 >>= 32",
            "*(u64 *)(r7 + 8) = r0",
            "r1 = r7",
            "r1 += 16",
            "r2 = 16",
            "call bpf_get_current_comm",
            "*(u32 *)(r7 + 0) = 1",
            "*(u32 *)(r7 + 4) = 0",
            "r1 = map#2 ll",
            "r2 = r7",
            "r3 = 32",
            "r4 = 1",
            "call bpf_ringbuf_output",
            "if r0 == 0 goto +10",
            "*(u32 *)(r10 - 8) = 1",
        ],
        "{text}"
    );
    // exit() sends a header-only record, then skips the rest of the block.
    assert_eq!(text.matches("call bpf_ringbuf_output").count(), 2, "{text}");
    assert!(text.contains("*(u32 *)(r7 + 0) = 2"), "{text}");
    assert!(text.contains("r3 = 8"), "{text}");
    // Nothing after `exit()` is generated. `@x` would be map#0.
    assert!(!text.contains("map#0"), "{text}");
}

#[test]
fn has_no_ring_buffer_without_events() {
    let compiled = compile_ok("tracepoint:a:b { @x = count(); }");
    assert!(compiled.ring.is_none());
    assert!(
        compiled
            .object
            .maps
            .iter()
            .all(|m| m.kind != MapType::RingBuf)
    );
}

#[test]
fn reads_tracepoint_arguments() {
    let compiled = compile_ok(
        "tracepoint:a:b /args.a + args.b + args.c + args.big/ { @[args.name, str(args.path, 8)] = count(); }",
    );
    let text = listing(&compiled.object.programs[0]);
    let body: Vec<&str> = text
        .lines()
        .map(|l| l.split_once(": ").unwrap().1)
        .collect();
    // Signed fields narrower than 8 bytes are sign-extended; unsigned and
    // 8-byte ones aren't.
    for expected in [
        ["r0 = *(u32 *)(r6 + 8)", "r0 <<= 32", "r0 s>>= 32"].as_slice(),
        &["r0 = *(u8 *)(r6 + 12)", "r1 = *(u64 *)(r10 - 32)"],
        &["r0 = *(u16 *)(r6 + 14)", "r0 <<= 48", "r0 s>>= 48"],
        &["r0 = *(u64 *)(r6 + 40)", "r1 = *(u64 *)(r10 - 32)"],
        // char name[13] at 16: copied in aligned pieces of 8, 4 and 1.
        &[
            "r0 = *(u64 *)(r6 + 16)",
            "*(u64 *)(r7 + 0) = r0",
            "r0 = *(u32 *)(r6 + 24)",
            "*(u32 *)(r7 + 8) = r0",
            "r0 = *(u8 *)(r6 + 28)",
            "*(u8 *)(r7 + 12) = r0",
        ],
        // A kernel pointer, since `a:b` isn't a syscall tracepoint.
        &[
            "r0 = *(u64 *)(r6 + 32)",
            "r3 = r0",
            "r1 = r7",
            "r1 += 16",
            "r2 = 8",
            "call bpf_probe_read_kernel_str",
        ],
    ] {
        assert!(
            body.windows(expected.len()).any(|w| w == expected),
            "{expected:?} in\n{text}"
        );
    }
    assert_eq!(compiled.maps[0].key.size, 24);
}

#[test]
fn reports_expressions_that_need_too_much_stack() {
    // `1 + (1 + (...))` keeps each left side in a temporary while it
    // evaluates the right side, so n levels need n temporaries at once.
    let nested = |n: usize| {
        let expr = (0..n).fold("1".to_string(), |acc, _| format!("1 + ({acc})"));
        let source = Source::new("-e", format!("tracepoint:a:b /{expr}/ {{ }}")).unwrap();
        let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint);
        compile(&checked.unwrap().script, &Options::new(DEFAULT_MAP_ENTRIES))
    };
    // Use the stack that scry gives scripts, because the frames of a debug
    // build are large.
    crate::syntax::on_script_stack(|| {
        assert!(nested(MAX_TEMPS).is_ok());
        let err = nested(MAX_TEMPS + 1).unwrap_err();
        assert_eq!(err.code, Code::ExpressionTooComplex);
    })
    .unwrap();
}

#[test]
fn caps_key_size_and_uses_the_entry_count() {
    let source = Source::new(
        "-e",
        "tracepoint:a:b { @big[comm, comm, comm, comm, comm, comm, comm, comm, pid] = count(); }",
    )
    .unwrap();
    let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
    let err = compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)).unwrap_err();
    assert_eq!(err.code, Code::MapKeyTooLarge);
    assert_eq!(
        err.message,
        "the key of `@big` takes 136 bytes, over the limit of 128"
    );

    let source = Source::new("-e", "tracepoint:a:b { @[pid] = count(); }").unwrap();
    let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
    let compiled = compile(&checked.script, &Options::new(10)).unwrap();
    assert_eq!(compiled.object.maps[0].max_entries, 10);
}

mod props {
    use proptest::prelude::*;

    use super::*;
    use crate::codegen::strategies::{FAKE, script};

    proptest! {
        // Statements in a macro compile to the same code as they do where
        // the macro is used.
        #[test]
        fn macros_compile_as_what_they_stand_for(text in script(&FAKE)) {
            let start = "$x = 1; $y = 2; ";
            let mut macros = String::new();
            let mut uses = String::new();
            for (i, line) in text.lines().enumerate() {
                match line.split_once(start) {
                    Some((head, body)) if !body.contains("return") => {
                        let body = body.strip_suffix('}').unwrap();
                        // The last statement ends with `;`, so it isn't
                        // the macro's value.
                        macros += &format!("macro b{i}($x, $y) {{ {body}; }}\n");
                        uses += &format!("{head}{start}b{i}($x, $y); }}\n");
                    }
                    _ => uses += &format!("{line}\n"),
                }
            }
            let compiled = |text: &str| {
                let source = Source::new("-e", text).unwrap();
                let target = crate::types::target::FakeKernel { bpf_loop: true };
                parse(&source)
                    .and_then(|script| types::check(&source, &script, &target))
                    .and_then(|checked| compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)))
                    .map(|c| {
                        let programs = c.object.programs.into_iter();
                        programs
                            .map(|p| (p.insns, p.callbacks.into_iter().map(|c| c.insns).collect::<Vec<_>>()))
                            .collect::<Vec<_>>()
                    })
                    .map_err(|d| d.message)
            };
            prop_assert_eq!(compiled(&text), compiled(&(macros + &uses)));
        }

        #[test]
        fn compiles_any_script_or_says_why(text in script(&FAKE), bpf_loop in any::<bool>()) {
            let source = Source::new("-e", text.as_str()).unwrap();
            let target = crate::types::target::FakeKernel { bpf_loop };
            let result = parse(&source)
                .and_then(|script| types::check(&source, &script, &target))
                .and_then(|checked| compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)));
            let compiled = match result {
                Ok(compiled) => compiled,
                Err(diagnostic) => {
                    prop_assert!(diagnostic.span.end as usize <= text.len(), "{:?}", diagnostic);
                    diagnostic.render(&source);
                    return Ok(());
                }
            };
            if let Err(violation) = validate::object(&compiled.object) {
                return Err(TestCaseError::fail(violation.to_string()));
            }
            for program in &compiled.object.programs {
                prop_assert_eq!(program.insns.len(), program.spans.len());
                for callback in &program.callbacks {
                    prop_assert_eq!(callback.insns.len(), callback.spans.len());
                }
                for (_, span) in program.linked() {
                    prop_assert!(span.start <= span.end && span.end as usize <= text.len(), "{:?}", span);
                }
            }
        }
    }
}
