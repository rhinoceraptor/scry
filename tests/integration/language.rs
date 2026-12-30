//! Tests of the language, run on the VM. The workloads are started with `-c`,
//! so nothing else is traced and the counts are exact.

use predicates::str::contains;
use regex::Regex;
use serde_json::{Value, json};

use crate::support::{dd, json_lines, setup, skip};

#[test]
#[ignore = "needs a test VM"]
fn counts_by_key() {
    let ctx = setup();
    let run = ctx
        .trace("tracepoint:syscalls:sys_enter_openat { @[comm] = count(); }")
        .command("cat /etc/hostname")
        .run();
    run.assert_ok();
    assert_eq!(run.finished()["reason"], "command_exited");
    let keys = run.string_keys("@");
    assert!(keys.contains(&"cat"), "cat is among the keys: {keys:?}");
    assert!(
        keys.iter().all(|k| ["sh", "cat"].contains(k)),
        "only the command is traced: {keys:?}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn predicates_and_printf() {
    let ctx = setup();
    let run = ctx
        .trace(r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ { printf("read %d from fd %d\n", args.count, args.fd); }"#)
        .command(dd(3))
        .run();
    run.assert_ok();
    assert_eq!(run.printed, ["read 777 from fd 0\n"; 3]);
}

#[test]
#[ignore = "needs a test VM"]
fn cpid_is_the_commands_process() {
    let ctx = setup();
    let script = r#"BEGIN { printf("%d\n", cpid); }
        tracepoint:syscalls:sys_enter_read /args.count == 777 && pid == cpid/ { @n = count(); }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    let cpid: u32 = run.printed[0].trim().parse().expect("a process ID");
    assert!(cpid > 1, "{:?}", run.printed);
    assert_eq!(run.value("@n")["count"], 3, "dd's reads, as cpid");
    // Without a command there is no `cpid`.
    ctx.on(["check", "-e", script])
        .assert()
        .failure()
        .stderr(contains("`cpid` is the process ID of the command"));
}

#[test]
#[ignore = "needs a test VM"]
fn aggregates() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @c = count(); @s = sum(args.count); @mn = min(args.fd); @mx = max(args.count);
        @a = avg(args.count); @st = stats(args.count); @k[comm] = sum(1);
    }";
    let run = ctx.trace(script).command(dd(4)).run();
    run.assert_ok();
    assert_eq!(run.value("@c")["count"], 4, "count()");
    assert_eq!(run.value("@s")["sum"], 3108, "sum()");
    assert_eq!(run.value("@mn")["min"], 0, "min()");
    assert_eq!(run.value("@mx")["max"], 777, "max()");
    assert_eq!(
        *run.value("@a"),
        json!({"key": [], "avg": 777, "count": 4}),
        "avg()"
    );
    assert_eq!(
        *run.value("@st"),
        json!({"key": [], "count": 4, "avg": 777, "total": 3108}),
        "stats()"
    );
    assert_eq!(
        run.entries("@k"),
        [json!({"key": ["dd"], "sum": 4})],
        "sum() by comm"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn histograms() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @h = hist(args.count); @l = lhist(args.count, 0, 1000, 100); @neg = lhist(0 - 5, -10, 10, 5);
    }";
    let run = ctx.trace(script).command(dd(2)).run();
    run.assert_ok();
    assert_eq!(
        run.value("@h")["hist"],
        json!([{"min": 512, "max": 1023, "count": 2}]),
        "hist()"
    );
    assert_eq!(
        run.value("@l")["lhist"],
        json!([{"min": 700, "max": 799, "count": 2}]),
        "lhist()"
    );
    assert_eq!(
        run.value("@neg")["lhist"],
        json!([{"min": -5, "max": -1, "count": 2}]),
        "lhist() of a negative value"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn map_values_has_key_and_len() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @last = args.count; @n[comm] = @n[comm] + 1;
        if (has_key(@n["dd"])) { @seen = 1; }
        if (has_key(@n["nope"])) { @wrong = 1; }
    }
    END { printf("len %d\n", len(@n)); }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.value("@last")["value"], 777, "@last");
    assert_eq!(
        run.entries("@n"),
        [json!({"key": ["dd"], "value": 3})],
        "@n"
    );
    assert_eq!(run.value("@seen")["value"], 1, "@seen");
    assert!(run.map("@wrong").is_none(), "@wrong");
    assert_eq!(run.printed, ["len 1\n"]);
}

#[test]
#[ignore = "needs a test VM"]
fn delete() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_openat { @open[tid] = nsecs; }
    tracepoint:syscalls:sys_exit_openat /has_key(@open[tid])/ { @done = count(); delete(@open[tid]); }";
    let run = ctx.trace(script).command("cat /etc/hostname").run();
    run.assert_ok();
    assert!(run.count("@done") >= 1, "@done counts the opens");
    assert!(
        run.map("@open").unwrap_or_default().is_empty(),
        "@open after deleting"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn delete_from_keyless_maps_and_histograms() {
    let ctx = setup();
    // dd reads and then writes, three times. Each write deletes the entries
    // added by the reads, on every CPU.
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @n = count(); @h[1] = hist(args.count); @l = lhist(args.count, 0, 1000, 100); @v = 5; @kept = count();
    }
    tracepoint:syscalls:sys_enter_write /args.count == 777/ { delete(@n); delete(@h[1]); delete(@l); delete(@v); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    for map in ["@n", "@h", "@l", "@v"] {
        assert!(
            run.map(map).unwrap_or_default().is_empty(),
            "{map} after deleting"
        );
    }
    assert_eq!(run.value("@kept")["count"], 3, "@kept");
}

#[test]
#[ignore = "needs a test VM"]
fn print_and_clear_from_probes() {
    let ctx = setup();
    // Each read prints @n, and each write clears @k. Userspace does this when
    // it reads the ring buffer, so the printed count can be higher than it was
    // when the print was sent.
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ { @n = count(); @k[1] = count(); print(@n); }
    tracepoint:syscalls:sys_enter_write /args.count == 777/ { clear(@k); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    let prints: Vec<&Value> = run
        .messages_of("map")
        .filter(|m| m["name"] == "@n")
        .collect();
    // The probe prints three times, and the results are printed at the end.
    assert_eq!(prints.len(), 4, "prints of @n: {prints:?}");
    for print in prints {
        let total: u64 = print["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["count"].as_u64())
            .sum();
        assert!(total >= 1, "every print shows a count: {print}");
    }
    assert_eq!(run.value("@n")["count"], 3, "@n at the end");
    assert!(
        run.map("@k").unwrap_or_default().is_empty(),
        "@k after clearing"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn zero_and_trunc() {
    let ctx = setup();
    // This counts dd's system calls in three maps. @all isn't changed. END
    // keeps the 2 largest entries of @top and zeroes @zero. When dd exits, a
    // probe zeroes @exit.
    let script = "tracepoint:raw_syscalls:sys_enter { @all[args.id] = count(); @top[args.id] = count(); @zero[args.id] = count(); @exit[args.id] = count(); }
    tracepoint:syscalls:sys_enter_exit_group { zero(@exit); }
    END { trunc(@top, 2); zero(@zero); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    let counts_of = |map: &str| {
        let mut counts: Vec<u64> = run
            .entries(map)
            .iter()
            .map(|e| e["count"].as_u64().unwrap())
            .collect();
        counts.sort_unstable_by(|a, b| b.cmp(a));
        counts
    };
    let keys_of = |map: &str| {
        let mut keys: Vec<String> = run.keys(map).iter().map(Value::to_string).collect();
        keys.sort_unstable();
        keys
    };
    let all = counts_of("@all");
    assert!(
        all.len() > 2,
        "dd makes more than 2 kinds of syscall: {all:?}"
    );
    assert_eq!(counts_of("@top"), all[..2], "the 2 largest");
    for map in ["@zero", "@exit"] {
        assert_eq!(keys_of(map), keys_of("@all"), "{map} keeps every key");
        assert!(counts_of(map).iter().all(|&n| n == 0), "{map} is all zeros");
    }
}

#[test]
#[ignore = "needs a test VM"]
fn normalize() {
    let ctx = setup();
    // There are three reads of 777 bytes, which is 2331 bytes, or 23 when
    // divided by 100. When dd exits, a probe normalizes @avg, whose average is
    // 777.
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ { @bytes = sum(args.count); @avg[1] = avg(args.count); @raw = sum(args.count); }
    tracepoint:syscalls:sys_enter_exit_group { normalize(@avg, 10); }
    END { normalize(@bytes, 100); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(
        run.last_map("@bytes")["entries"][0]["sum"],
        23,
        "@bytes in hundreds"
    );
    assert_eq!(
        run.last_map("@bytes")["divided_by"],
        100,
        "@bytes says what it was divided by"
    );
    assert_eq!(
        run.last_map("@avg")["entries"][0]["avg"],
        77,
        "@avg in tens"
    );
    assert_eq!(
        run.last_map("@raw")["entries"][0]["sum"],
        2331,
        "@raw, left alone"
    );
    assert!(
        run.last_map("@raw")["divided_by"].is_null(),
        "@raw has no divisor"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn printa() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ { @r[comm, args.fd] = count(); }
    tracepoint:syscalls:sys_enter_exit_group { printa("from a probe: %@d %s %d\n", @r); }
    END { printa("%-4s fd %d: %@d\n", @r); }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(
        run.printed.concat(),
        "from a probe: 3 dd 0\ndd   fd 0: 3\n",
        "each entry through the format"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn log_linear_histograms() {
    let ctx = setup();
    // dd's three reads of 777 bytes are in the bucket [700, 800), and -777 is
    // below the first power. @wide has 962 buckets, which is the most that the
    // verifier has to handle in these tests.
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @ll = llhist(args.count, 10, 0, 3, 10);
        @neg = llhist(0 - args.count, 10, 0, 3, 10);
        @wide[comm] = llhist(args.count, 2, 6, 35, 64);
    }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    let llhist = |map: &str| &run.last_map(map)["entries"][0]["llhist"];
    assert_eq!(
        *llhist("@ll"),
        json!([{"min": 700, "max": 799, "count": 3}]),
        "777 in [700, 800)"
    );
    assert_eq!(
        *llhist("@neg"),
        json!([{"min": null, "max": 0, "count": 3}]),
        "-777 below 1"
    );
    assert_eq!(
        *llhist("@wide"),
        json!([{"min": 768, "max": 783, "count": 3}]),
        "777 in [768, 784), buckets 16 wide from 512"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn reading_maps_in_end() {
    let ctx = setup();
    // Reading an aggregate adds up the values from every CPU, a key can
    // contain a map read, and each statement uses the current contents of the
    // map.
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @n[comm] = count(); @s[args.fd] = sum(args.count); @a = avg(args.count);
        @v[1] = 0; @v[2] = args.fd + 5;
    }
    END {
        $k = 2;
        printf("%d %d %d %d %d %d %d\n", @n["dd"], @n["nope"], @s[@v[1]], @a, @v[$k], has_key(@v[2]), has_key(@v[3]));
        clear(@n);
        printf("%d\n", @n["dd"]);
    }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(
        run.printed.concat(),
        "3 0 2331 777 5 1 0\n0\n",
        "values read in END"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn a_map_read_inside_a_reads_key() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @fd[tid] = args.fd + 10;
        @by[10] = args.count;
        @got = @by[@fd[tid]];
        @has = has_key(@by[@fd[tid] + @fd[tid] - 10]);
    }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.value("@got")["value"], 777, "@by[@fd[tid]]");
    assert_eq!(
        run.value("@has")["value"],
        1,
        "has_key() with reads in its key"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn strings_in_maps() {
    let ctx = setup();
    // `comm` and a user string are stored in maps and thread variables, and
    // then read in probes, as keys, and in END.
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ { @who[args.fd] = comm; self->who = comm; @last = comm; @gone[tid] = comm; }
    tracepoint:syscalls:sys_exit_read /self->who == "dd"/ { @back[self->who] = count(); delete(self->who); }
    tracepoint:syscalls:sys_enter_openat /comm == "dd"/ { self->path = str(args.filename); }
    tracepoint:syscalls:sys_exit_openat /comm == "dd"/ { @opened[self->path] = count(); delete(self->path); }
    END { printf("%s %s %d\n", @who[0], @last, has_key(@who[1])); clear(@gone); }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    // The map is empty after it is cleared, so it isn't printed.
    assert!(run.map("@gone").is_none(), "a map of strings, cleared");
    assert_eq!(run.printed.concat(), "dd dd 0\n", "strings read in END");
    assert_eq!(
        *run.value("@back"),
        json!({"key": ["dd"], "count": 3}),
        "a string read back as a key"
    );
    assert_eq!(
        *run.value("@who"),
        json!({"key": [0], "value": "dd"}),
        "a map of strings"
    );
    assert_eq!(
        *run.value("@last"),
        json!({"key": [], "value": "dd"}),
        "a keyless map of strings"
    );
    let zero: Vec<&Value> = run
        .entries("@opened")
        .iter()
        .filter(|e| e["key"] == json!(["/dev/zero"]))
        .map(|e| &e["count"])
        .collect();
    assert_eq!(zero, [&json!(1)], "a user string kept in a thread variable");
}

#[test]
#[ignore = "needs a test VM"]
fn probe_groups_and_filters() {
    let ctx = setup();
    // Use kernel functions and a syscall exit instead of syscall entries,
    // which some 7.0 kernels only run on one CPU.
    let script = r#"probeset io = kprobe:vfs_read, kprobe:vfs_write
    probeset io_returns = kretprobe:vfs_read, kretprobe:vfs_write
    filter sized = args.count == 777
    filter from_dd = comm == "dd"
    io /sized && from_dd/ { @calls[func] = count(); }

    probeset mixed = io, tracepoint:syscalls:sys_exit_read
    mixed /from_dd/ { @kinds[probe] = count(); }

    pair op[tid, func] = io /sized/ -> io_returns
    filter whole = retval == 777
    op:end /whole/ { @ops[func] = count(); }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    let by_func = [
        json!({"key": ["vfs_read"], "count": 3}),
        json!({"key": ["vfs_write"], "count": 3}),
    ];
    assert_eq!(
        run.sorted_entries("@calls"),
        by_func,
        "a group with filters"
    );
    assert_eq!(
        run.sorted_entries("@ops"),
        by_func,
        "a pair of groups, filtered at the start and in the handler"
    );
    let mut kinds = run.string_keys("@kinds");
    kinds.sort_unstable();
    assert_eq!(
        kinds,
        [
            "kprobe:vfs_read",
            "kprobe:vfs_write",
            "tracepoint:syscalls:sys_exit_read"
        ],
        "a group mixing kinds of probes"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn thread_variables() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ { self->start = nsecs; }
    tracepoint:syscalls:sys_exit_read /self->start != 0/ { @took = hist(nsecs - self->start); @n = count(); self->start = 0; }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.value("@n")["count"], 3, "matched reads");
    let total: u64 = run.value("@took")["hist"]
        .as_array()
        .unwrap()
        .iter()
        .map(|bucket| bucket["count"].as_u64().unwrap())
        .sum();
    assert_eq!(total, 3, "histogram total");
}

#[test]
#[ignore = "needs a test VM"]
fn if_else_and_ternary() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        if (args.fd == 0) { @a = count(); } else { @b = count(); }
        @t[args.fd == 0 ? "stdin" : "other"] = count();
    }"#;
    let run = ctx.trace(script).command(dd(2)).run();
    run.assert_ok();
    assert_eq!(run.value("@a")["count"], 2, "the if side");
    assert!(run.map("@b").is_none(), "the else side");
    assert_eq!(
        run.entries("@t"),
        [json!({"key": ["stdin"], "count": 2})],
        "?:"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn scratch_variables() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ { $x = args.count * 2; $x += 1; @v = max($x); }";
    let run = ctx.trace(script).command(dd(1)).run();
    run.assert_ok();
    assert_eq!(run.value("@v")["max"], 1555);
}

#[test]
#[ignore = "needs a test VM"]
fn integers_and_casts() {
    let ctx = setup();
    let script = r#"BEGIN { printf("%d %d %d %d %d\n", -7 / 2, -7 % 2, (u8)300, (s8)200, 1 << 40); }
    tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        printf("%d %d %d %d\n", (0 - args.count) / 2, (0 - args.count) % 10, (u8)args.count, (s8)args.count);
    }"#;
    let run = ctx.trace(script).command(dd(1)).run();
    run.assert_ok();
    assert_eq!(
        run.printed,
        ["-3 -1 44 -56 1099511627776\n", "-388 -7 9 9\n"]
    );
}

#[test]
#[ignore = "needs a test VM"]
fn strings() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_openat {
        $p = str(args.filename);
        if (strncmp($p, "/etc/host", 9) == 0) { @f[$p] = count(); }
        if ($p == "/etc/hostname") { @eq = count(); }
    }"#;
    let run = ctx.trace(script).command("cat /etc/hostname").run();
    run.assert_ok();
    assert_eq!(
        run.entries("@f"),
        [json!({"key": ["/etc/hostname"], "count": 1})],
        "strncmp()"
    );
    assert_eq!(run.value("@eq")["count"], 1, "==");
}

#[test]
#[ignore = "needs a test VM"]
fn string_functions() {
    let ctx = setup();
    let script = r#"BEGIN { $s = str_concat("ab", "cd"); printf("%s %d %d\n", $s, strlen($s), strstr($s, "cd")); }
    tracepoint:syscalls:sys_enter_openat /strcontains(str(args.filename), "hostname")/ {
        $p = str(args.filename);
        printf("%s %d %d %d %d\n", str_concat(comm, str_concat(":", $p)), strlen($p), strstr($p, "host"),
            memcmp(args.filename, "/etc/", 5), memcmp(args.filename, "/usr/", 5));
    }"#;
    let run = ctx.trace(script).command("cat /etc/hostname").run();
    run.assert_ok();
    assert_eq!(run.printed, ["abcd 4 2\n", "cat:/etc/hostname 13 5 0 1\n"]);
}

#[test]
#[ignore = "needs a test VM"]
fn paths() {
    let ctx = setup();
    let run = ctx
        .trace("fentry:security_file_open { @[path(args.file->f_path)] = count(); }")
        .command("cat /etc/../etc/passwd")
        .run();
    run.assert_ok();
    let paths = run.string_keys("@");
    assert!(paths.contains(&"/etc/passwd"), "{paths:?}");
    // The kernel doesn't allow `path()` in most functions, and that isn't
    // reported as a bug in scry.
    let run = ctx
        .trace("fentry:vfs_read { @[path(args.file->f_path)] = count(); }")
        .command("true")
        .run();
    // One error points at the script, and the other says where `path()` is
    // allowed.
    assert_eq!(run.errors.len(), 2, "{:?}", run.errors);
    for error in &run.errors {
        assert_eq!(error["code"], "verifier-rejected");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains("doesn't allow `path()`"), "{message}");
    }
}

// `check` and `run` say that `socket_cookie()` can change a socket. A cookie
// that is read when a function starts can be kept until it returns.
#[test]
#[ignore = "needs a test VM"]
fn socket_cookies() {
    let ctx = setup();
    let script = "fentry:tcp_sendmsg { self->cookie = socket_cookie(args.sk); }
    fexit:tcp_sendmsg /self->cookie/ {
        @same[args.sk->__sk_common.skc_cookie.counter == self->cookie] = sum(retval);
        delete(self->cookie);
    }";
    let warns = |messages: &[Value]| {
        messages
            .iter()
            .filter(|m| m["type"] == "warning" && m["code"] == "socket-cookie")
            .count()
    };
    let check = ctx.on(["check", "--json", "-e", script]).output().unwrap();
    assert!(check.status.success());
    assert_eq!(warns(&json_lines(&check.stdout)), 1);
    let run = ctx
        .trace(script)
        .command("exec bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; echo hello >&3'")
        .run();
    run.assert_ok();
    assert_eq!(warns(&run.messages), 1, "{:?}", run.messages);
    let entries = run.entries("@same");
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["key"], json!([1]));
    assert_eq!(entries[0]["sum"], 6);
}

#[test]
#[ignore = "needs a test VM"]
fn data_loc_strings() {
    let ctx = setup();
    let run = ctx
        .trace("tracepoint:sched:sched_process_exec { @[args.filename] = count(); }")
        .command("/bin/true")
        .run();
    run.assert_ok();
    let names = run.string_keys("@");
    assert!(
        names.contains(&"/bin/true"),
        "/bin/true is among: {names:?}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn join() {
    let ctx = setup();
    let run = ctx
        .trace(r#"tracepoint:syscalls:sys_enter_execve { printf("%s\n", join(args.argv)); }"#)
        .command("/bin/echo one two three")
        .run();
    run.assert_ok();
    assert!(
        run.printed.iter().any(|p| p == "/bin/echo one two three\n"),
        "printed: {:?}",
        run.printed
    );
}

#[test]
#[ignore = "needs a test VM"]
fn identity_builtins() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_openat {
        @ids[pid == tid, uid, gid, username] = count();
        @misc[cgroup != 0, curtask != 0, nsecs > elapsed, cpu < 4096, ppid != 0] = count();
        @p[pid] = count();
    }";
    let run = ctx.trace(script).command("cat /etc/hostname").run();
    run.assert_ok();
    assert_eq!(
        run.keys("@ids"),
        [json!([1, 0, 0, "root"])],
        "pid, uid, gid, username"
    );
    assert_eq!(
        run.keys("@misc"),
        [json!([1, 1, 1, 1, 1])],
        "cgroup, curtask, nsecs, elapsed, cpu, ppid"
    );
    assert_eq!(
        run.keys("@p"),
        [json!([run.started()["only_pid"]])],
        "pid is the command's"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn script_arguments() {
    let ctx = setup();
    let run = ctx
        .trace(r#"BEGIN { printf("%d %s %d\n", $1, str($2), $#); }"#)
        .args(["42", "hello there"])
        .run();
    run.assert_ok();
    assert_eq!(run.printed, ["42 hello there 2\n"]);
}

#[test]
#[ignore = "needs a test VM"]
fn numbers_of_stats() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ { @s[comm] = stats(args.count); @one = stats(-5); }
    END {
        printf("%d %d %d\n", @s["dd"].count, @s["dd"].avg, @s["dd"].total);
        printf("%d %d\n", @s["no"].count, @one.total);
        for ($comm, $s) in @s { printf("%s %d %d %d\n", $comm, $s.count, $s.avg, $s.total); }
    }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.printed, ["3 777 2331\n", "0 -15\n", "dd 3 777 2331\n"]);
}

#[test]
#[ignore = "needs a test VM"]
fn time_series() {
    let ctx = setup();
    // The shell waits for each sleep, so there is something to count every
    // 0.3s for one and a half seconds. @few only keeps the last two intervals
    // of 100ms, so its buckets are reused.
    let script = r#"tracepoint:syscalls:sys_enter_wait4 {
        @n = count();
        @sum[comm] = tseries(1, 100ms, 100, "sum");
        @last = tseries(777, 100ms, 100);
        @min = tseries(-(777 + cpu), 100ms, 100, "min");
        @max = tseries(777, 100ms, 100, "max");
        @few = tseries(1, 100ms, 2, "sum");
    }"#;
    let run = ctx
        .trace(script)
        .command("for i in 1 2 3 4 5; do sleep 0.3; done")
        .run();
    run.assert_ok();
    let total = run.count("@n") as i64;
    let points = |map: &str| -> Vec<(u64, i64)> {
        let entry = run.value(map);
        assert_eq!(entry["interval_ns"], 100_000_000);
        let points = entry["tseries"].as_array().expect("a series");
        points
            .iter()
            .map(|p| {
                (
                    p["start_ns"].as_u64().unwrap(),
                    p["value"].as_i64().unwrap(),
                )
            })
            .collect()
    };
    let sums = points("@sum");
    assert!(sums.len() >= 5, "a point for each sleep: {sums:?}");
    assert_eq!(sums.iter().map(|(_, n)| n).sum::<i64>(), total);
    for pair in sums.windows(2) {
        let apart = pair[1].0 - pair[0].0;
        assert!(apart > 0 && apart.is_multiple_of(100_000_000), "{sums:?}");
    }
    assert!(points("@last").iter().all(|&(_, n)| n == 777));
    assert!(points("@max").iter().all(|&(_, n)| n == 777));
    assert!(points("@min").iter().all(|&(_, n)| n <= -777));
    let few: i64 = points("@few").iter().map(|(_, n)| n).sum();
    assert!(
        (1..total).contains(&few),
        "only the last of {total}, not {few}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn errorf_and_warnf() {
    let ctx = setup();
    let script = r#"BEGIN { warnf("starting\n"); }
    tracepoint:syscalls:sys_enter_read /args.count == 777/ { errorf("%s read %d", comm, args.count); }"#;
    let run = ctx.trace(script).command(dd(2)).run();
    run.assert_ok();
    assert!(run.printed.is_empty());
    let warnings: Vec<_> = run.messages_of("warnf").collect();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0]["line"], 1);
    let errors: Vec<_> = run.messages_of("errorf").collect();
    assert_eq!(errors.len(), 2);
    assert_eq!(
        (&errors[0]["text"], &errors[0]["line"], &errors[0]["args"]),
        (&json!("dd read 777"), &json!(2), &json!(["dd", 777]))
    );

    // These count toward the event limit, like `printf()`.
    let run = ctx
        .trace(script)
        .command(dd(5))
        .flags(["--max-events", "3"])
        .run();
    assert_eq!(run.finished()["reason"], "event_limit");
}

#[test]
#[ignore = "needs a test VM"]
fn named_options() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == getopt("count", 1)/ {
        @[getopt("label", "none"), getopt("extra")] = count();
    }"#;
    let run = ctx
        .trace(script)
        .command(dd(3))
        .args(["--", "--count=777", "--label=dd", "--extra"])
        .run();
    run.assert_ok();
    assert_eq!(run.entries("@"), [json!({"key": ["dd", 1], "count": 3})]);
}

#[test]
#[ignore = "needs a test VM"]
fn begin_end_and_interval() {
    let ctx = setup();
    let script = r#"BEGIN { printf("begin\n"); } interval:ms:200 { printf("tick\n"); } END { printf("end\n"); }"#;
    let run = ctx.trace(script).flags(["--duration", "1100ms"]).run();
    run.assert_ok();
    assert_eq!(run.printed.first().map(String::as_str), Some("begin\n"));
    assert_eq!(run.printed.last().map(String::as_str), Some("end\n"));
    let ticks = run.printed.iter().filter(|p| *p == "tick\n").count();
    assert!(
        (4..=6).contains(&ticks),
        "about 5 ticks in 1.1s, not {ticks}"
    );
    assert_eq!(run.finished()["reason"], "time_limit");
}

#[test]
#[ignore = "needs a test VM"]
fn exit_from_a_probe() {
    let ctx = setup();
    let run = ctx
        .trace(r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ { printf("once\n"); exit(); }"#)
        .command(dd(5))
        .run();
    run.assert_ok();
    assert_eq!(run.printed, ["once\n"]);
    assert_eq!(run.finished()["reason"], "exit");
}

#[test]
#[ignore = "needs a test VM"]
fn print_of_the_top_n_and_clear() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_read { @r[args.count] = count(); }
    END { print(@r, 1); clear(@r); }";
    let run = ctx.trace(script).command(dd(5)).run();
    run.assert_ok();
    assert_eq!(
        run.entries("@r"),
        [json!({"key": [777], "count": 5})],
        "the top entry"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn for_loops() {
    let ctx = setup();
    // This is a loop in a kernel probe over the arguments of read() and
    // write(): fd 0 or 1, the address of the buffer, and 777. Other system
    // calls can have an old 777 left over in args[2], so check the number of
    // the system call too.
    let script = r#"tracepoint:raw_syscalls:sys_enter /args.args[2] == 777 && (args.id == READ || args.id == WRITE)/ {
        for $i in 0..3 { @arg[$i, args.args[$i] == 777 || args.args[$i] == 0] = count(); }
    }
    BEGIN { for $i in 1..4 { for $j in 0..$i { printf("%d%d\n", $i, $j); } } }"#;
    let read = ctx.vm.read_syscall();
    let script = script
        .replace("READ", &read.to_string())
        .replace("WRITE", &(read + 1).to_string());
    let run = ctx.trace(&script).command(dd(2)).run();
    run.assert_ok();
    let printed = run.printed.concat();
    assert_eq!(
        printed.lines().collect::<Vec<_>>(),
        ["10", "20", "21", "30", "31", "32"],
        "nested passes in BEGIN"
    );
    // dd's writes to fd 1 also match, but the address of the buffer is never 0
    // or 777.
    let mut args = run.keys("@arg");
    args.sort_by_key(Value::to_string);
    assert_eq!(
        args,
        [json!([0, 0]), json!([0, 1]), json!([1, 0]), json!([2, 1])],
        "each argument's pass"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn buf_and_r() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_openat /str(args.filename) == "/etc/hostname"/ {
        printf("%r|%r\n", buf(args.filename, 9), buf(args.filename, 14)); @[buf(args.filename, 4)] = count();
    }"#;
    let run = ctx.trace(script).command("cat /etc/hostname").run();
    run.assert_ok();
    assert_eq!(run.printed, ["/etc/host|/etc/hostname\\x00\n"]);
    assert_eq!(
        run.keys("@"),
        [json!([{"hex": "2f657463"}])],
        "a buffer key in JSON"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn formatted_values() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @ip[ntop(0x0100007f)] = count(); @who[username] = count();
        printf("%s|%s\n", strftime("%Y-%m-%d", nsecs), ntop(0x0101a8c0));
    }"#;
    let run = ctx.trace(script).command(dd(1)).run();
    run.assert_ok();
    assert_eq!(run.keys("@ip"), [json!(["127.0.0.1"])], "ntop() as a key");
    assert_eq!(run.keys("@who"), [json!(["root"])], "username as a key");
    let pattern = Regex::new(r"^\d{4}-\d\d-\d\d\|192\.168\.1\.1\n$").unwrap();
    assert!(
        run.printed
            .first()
            .is_some_and(|line| pattern.is_match(line)),
        "strftime() and ntop() in printf: {:?}",
        run.printed
    );
}

#[test]
#[ignore = "needs a test VM"]
fn tuples() {
    let ctx = setup();
    // This has a variable that is widened by a later assignment, a tuple that
    // reads the variable it is assigned to, a map of tuples whose string is
    // widened, and a thread variable that holds a tuple. END reads them,
    // including a key that isn't there.
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        $t = (args.fd, comm);
        $t = ($t.0 + 1, $t.1);
        @last[tid] = $t;
        @pair = ("short", -1);
        @pair = ("a longer string", -2);
        @s[1] = comm;
        self->t = (args.count, "kept");
        printf("%s %d %s|%10s|\n", $t, $t.0, $t.1, (7, "x"));
    }
    tracepoint:syscalls:sys_exit_read /self->t.0 == 777/ { @back[self->t.1] = count(); delete(self->t); }
    END {
        $e = @pair;
        printf("%s %d %s %s\n", $e, $e.1, @pair.0, @last[0]);
        printa("%s\n", @pair);
        printa("%d %s\n", @s);
    }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    let line = "(1, dd) 1 dd|    (7, x)|\n";
    assert_eq!(
        run.printed,
        [
            line,
            line,
            line,
            "(a longer string, -2) -2 a longer string (0, )\n",
            "(a longer string, -2)\n",
            "1 dd\n",
        ]
    );
    let values: Vec<&Value> = run.entries("@last").iter().map(|e| &e["value"]).collect();
    assert_eq!(
        values,
        [&json!([1, "dd"])],
        "a map of tuples, as JSON arrays"
    );
    assert_eq!(
        run.value("@pair")["value"],
        json!(["a longer string", -2]),
        "a keyless map of tuples"
    );
    assert_eq!(
        *run.value("@back"),
        json!({"key": ["kept"], "count": 3}),
        "a tuple in a thread variable"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn loops_with_bounds_known_at_run_time_and_break() {
    let ctx = setup();
    // The loops in this script are:
    //
    // - 777 / 100 = 7 passes, which a `break` reduces to 5
    // - 777 passes, which all run with `bpf_loop`, and otherwise stop at the
    //   limit of 100 and are counted
    // - a loop with a `break` that finds the length of `comm`
    // - in END, a loop up to a value from a map, and one with 3000 passes,
    //   which is allowed in userspace
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        $n = args.count / 100;
        for $i in 0..$n { @passes = count(); if ($i == 4) { break; } }
        for $j in 0..args.count { @long = count(); }
        $len = 0;
        for $k in 0..16 { if (curtask->comm[$k] == 0) { break; } $len += 1; }
        @len[$len] = count();
    }
    END {
        $m = @passes / 5;
        for $i in 0..$m { printf("%d\n", $i); }
        for $j in 0..$m * 1000 { }
    }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.value("@passes")["count"], 15, "passes up to the break");
    let bpf_loop = ctx.vm.has_bpf_loop();
    let long = if bpf_loop { 777 } else { 100 };
    assert_eq!(
        run.value("@long")["count"],
        3 * long,
        "passes up to the most allowed"
    );
    assert_eq!(
        *run.value("@len"),
        json!({"key": [2], "count": 3}),
        "comm's length"
    );
    assert_eq!(run.printed, ["0\n", "1\n", "2\n"], "a loop in END");
    let cut = if bpf_loop { 0 } else { 3 };
    assert_eq!(
        run.finished()["cut_loops"],
        cut,
        "loops stopped at the most passes"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn long_loops_through_bpf_loop() {
    let ctx = setup();
    if !ctx.vm.has_bpf_loop() {
        let (major, minor) = ctx.vm.kernel;
        skip!("{major}.{minor} has no bpf_loop");
    }
    // One loop has constant bounds, but is too long to unroll. The other goes
    // up to the count of the read, and has an unrolled loop, a `break` and a
    // read of a variable in it.
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        for $i in 0..1000 { @constant = count(); }
        for $j in 0..args.count {
            @long = count();
            for $k in 0..3 { @inner[$k] = sum($j); }
            if ($j == 100) { break; }
        }
    }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(
        run.value("@constant")["count"],
        3000,
        "a constant loop of 1000 passes"
    );
    assert_eq!(run.value("@long")["count"], 303, "passes up to a break");
    let sum = 3 * (100 * 101 / 2);
    let sums: Vec<&Value> = run.entries("@inner").iter().map(|e| &e["sum"]).collect();
    assert_eq!(sums, [&json!(sum); 3], "an unrolled loop in one");
    assert_eq!(
        run.finished()["cut_loops"],
        0,
        "no loop stopped at the most passes"
    );

    // For a read of 77777 bytes, the loop stops at 10000 passes.
    let script = "tracepoint:syscalls:sys_enter_read /args.count == 77777/ {
        for $j in 0..args.count { @long = count(); }
    }";
    let run = ctx
        .trace(script)
        .command("dd if=/dev/zero of=/dev/null bs=77777 count=2 status=none")
        .run();
    run.assert_ok();
    assert_eq!(run.value("@long")["count"], 20000, "passes up to the most");
    assert_eq!(
        run.finished()["cut_loops"],
        2,
        "loops stopped at the most passes"
    );

    // `exit()` can be called in a loop.
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        for $i in 0..args.count { if ($i == 500) { printf("%d\n", $i); exit(); } }
        @after = count();
    }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    assert_eq!(run.finished()["reason"], "exit", "exit() in the loop");
    assert_eq!(run.printed, ["500\n"], "printed before exit()");
    assert!(
        run.map("@after").unwrap_or_default().is_empty(),
        "nothing after exit()"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn indexes_known_at_run_time() {
    let ctx = setup();
    // For read(0, buf, 777), args[fd + 2] is the count. Reading past the end
    // of an array gives 0.
    let script = "tracepoint:raw_syscalls:sys_enter /args.id == READ && args.args[2] == 777/ {
        $i = args.args[0] + 2;
        @count = max(args.args[$i]);
        @past[args.args[$i + 10]] = count();
        @comm[curtask->comm[args.args[0]], curtask->comm[args.args[0] + 100]] = count();
    }"
    .replace("READ", &ctx.vm.read_syscall().to_string());
    let run = ctx.trace(&script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.value("@count")["max"], 777, "args.args[fd + 2]");
    assert_eq!(
        *run.value("@past"),
        json!({"key": [0], "count": 3}),
        "an index past the end"
    );
    // comm[0] is 'd', and reading past the end gives 0.
    assert_eq!(
        *run.value("@comm"),
        json!({"key": [100, 0], "count": 3}),
        "curtask->comm[i]"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn tracepoint_char_arrays() {
    let ctx = setup();
    // sleep blocks, so it is switched out with its name in prev_comm.
    let script = "tracepoint:sched:sched_switch /args.prev_pid == pid/ {
        $i = (args.prev_pid & 0) + 1;
        @c[args.prev_comm, args.prev_comm[0], args.prev_comm[$i], args.prev_comm[$i + 100]] = count();
    }";
    let run = ctx.trace(script).command("sleep 0.2").run();
    run.assert_ok();
    // These are 's' and 'l' from "sleep", and 0 past the end. The process can
    // also be switched out before it calls exec, when it still has its earlier
    // name.
    let keys: Vec<Value> = run
        .keys("@c")
        .into_iter()
        .filter(|k| k[0] == "sleep")
        .collect();
    assert_eq!(
        keys,
        [json!(["sleep", 115, 108, 0])],
        "a char[16] field and its bytes"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn delete_above_the_first_assignment() {
    let ctx = setup();
    // dd reads and then writes. Each write deletes the entry added by its
    // read.
    let script = "tracepoint:syscalls:sys_enter_write /args.count == 777/ { delete(@pending[tid]); @deleted = count(); }
    tracepoint:syscalls:sys_enter_read /args.count == 777/ { @pending[tid] = args.count; }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.value("@deleted")["count"], 3, "deletes");
    assert!(
        run.map("@pending").unwrap_or_default().is_empty(),
        "@pending after deleting"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn comments_else_if_and_compound_assignments() {
    let ctx = setup();
    let script = "#!/usr/bin/env scry
// A comment on its own line.
/* A block comment,
   over two lines. */
tracepoint:syscalls:sys_enter_read /args.count == 777/ { // to the end of the line
    $x = 100; $x -= 1; $x *= 3; $x /= 2; $x %= 100;
    @x = max($x);
    if (args.fd == 5) { @which = max(1); } else if (args.fd == 0) { @which = max(2); } else { @which = max(3); }
}";
    let run = ctx.trace(script).command(dd(1)).run();
    run.assert_ok();
    // (100 - 1) * 3 / 2 % 100
    assert_eq!(run.value("@x")["max"], 48, "-=, *=, /= and %=");
    assert_eq!(run.value("@which")["max"], 2, "else if");
}

#[test]
#[ignore = "needs a test VM"]
fn operators() {
    let ctx = setup();
    // This runs the same operations in a kernel probe and in BEGIN, which scry
    // evaluates itself. 777 is 0x309.
    let ops = "~N, !N, !0, (0 - N) >> 4, N >> 4, N & 0xf, N | 0x1000, N ^ 0x309, N << 2, 0 - N < 1, 0xffffffffffffffff > N, N > 700 && N < 1000, N < 700 || N > 1000, N != 777";
    let format = r#""%d %d %d %d %d %d %d %d %d %d %d %d %d %d\n""#;
    let kernel = ops.replace('N', "args.count");
    let begin = ops.replace('N', "(u64)777");
    let script = format!(
        "tracepoint:syscalls:sys_enter_read /args.count == 777/ {{ printf({format}, {kernel}); }}
        BEGIN {{ printf({format}, {begin}); }}"
    );
    let run = ctx.trace(&script).command(dd(1)).run();
    run.assert_ok();
    let line = "-778 0 1 -49 48 9 4873 0 3108 1 1 1 0 0\n";
    assert_eq!(run.printed, [line, line], "in BEGIN, then in the kernel");
}

#[test]
#[ignore = "needs a test VM"]
fn print_of_values() {
    let ctx = setup();
    let script = r#"BEGIN { print(-3); print((1, "a")); }
    tracepoint:syscalls:sys_enter_read /args.count == 777/ { print(args.count); print(comm); exit(); }"#;
    let run = ctx.trace(script).command(dd(1)).run();
    run.assert_ok();
    assert_eq!(run.printed, ["-3\n", "(1, a)\n", "777\n", "dd\n"]);
}

#[test]
#[ignore = "needs a test VM"]
fn enums_by_name_and_buffers_in_hex() {
    let ctx = setup();
    // `sleep` asks for a relative time, so the mode is HRTIMER_MODE_REL, which
    // is 1.
    let script = r#"kprobe:hrtimer_nanosleep /comm == "sleep"/ {
        printf("%s %d %rh %rx\n", args.mode, args.mode, buf(curtask->comm, 2), buf(curtask->comm, 2));
        print(args.mode);
        exit();
    }"#;
    let run = ctx.trace(script).command("sleep 0.1").run();
    run.assert_ok();
    assert_eq!(
        run.printed,
        [
            "HRTIMER_MODE_REL 1 73 6c \\x73\\x6c\n",
            "HRTIMER_MODE_REL\n"
        ]
    );
}

#[test]
#[ignore = "needs a test VM"]
fn printf_conversions_and_flags() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        printf("[%x] [%X] [%#x] [%o] [%#o] [%u] [%i] [%+d] [% d]\n", args.count, args.count, args.count, 8, 8, 0 - 1, 42, 5, 5);
        printf("[%5d] [%-5d|] [%05d] [%c] [%.3s] [%-6s|] [%6s] [%p] [%%]\n", 42, 42, 42, 65, "abcdef", comm, comm, 4096);
    }"#;
    let run = ctx.trace(script).command(dd(1)).run();
    run.assert_ok();
    assert_eq!(
        run.printed,
        [
            "[309] [309] [0x309] [10] [010] [18446744073709551615] [42] [+5] [ 5]\n",
            "[   42] [42   |] [00042] [A] [abc] [dd    |] [    dd] [0x1000] [%]\n",
        ]
    );
}

#[test]
#[ignore = "needs a test VM"]
fn str_with_a_length_and_buf_of_arrays() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_openat /str(args.filename) == "/etc/hostname"/ {
        @short[str(args.filename, 5)] = count();
        @comm[buf(curtask->comm, 4)] = count();
    }
    tracepoint:raw_syscalls:sys_enter /args.id == READ && args.args[2] == 777/ { @args[buf(args.args)] = count(); }"#
        .replace("READ", &ctx.vm.read_syscall().to_string());
    let run = ctx.trace(&script).command("cat /etc/hostname").run();
    run.assert_ok();
    assert_eq!(
        run.value("@short")["key"],
        json!(["/etc"]),
        "the first 4 bytes and a NUL"
    );
    assert_eq!(
        run.value("@comm")["key"],
        json!([{"hex": "63617400"}]),
        "a kernel array's first bytes: cat"
    );
    let run = ctx.trace(&script).command(dd(1)).run();
    run.assert_ok();
    // There are six 8-byte arguments, and the count is the third.
    let hex = run.value("@args")["key"][0]["hex"].as_str().unwrap();
    assert_eq!(hex.len(), 96, "the whole array: {hex}");
    assert_eq!(
        &hex[32..48],
        "0903000000000000",
        "the count, 777, little-endian"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn several_probes_in_a_block_and_userspace_builtins() {
    let ctx = setup();
    let block = "tracepoint:syscalls:sys_enter_read, tracepoint:syscalls:sys_enter_write /args.count == 777/ { @[probe] = count(); }";
    let script = format!(
        r#"{block}
        BEGIN {{ printf("%s %d %d\n", probe, nsecs > 0, elapsed < 1000000000); }}
        interval:200ms {{ printf("%s %d\n", probe, elapsed >= 200000000); exit(); }}
        END {{ printf("%s\n", probe); }}"#
    );
    let run = ctx.trace(&script).command("sleep 5").run();
    run.assert_ok();
    assert_eq!(run.printed, ["BEGIN 1 1\n", "interval:200ms 1\n", "END\n"]);
    assert_eq!(run.finished()["reason"], "exit");
    let run = ctx.trace(block).command(dd(2)).run();
    run.assert_ok();
    assert_eq!(
        run.sorted_entries("@"),
        [
            json!({"key": ["tracepoint:syscalls:sys_enter_read"], "count": 2}),
            json!({"key": ["tracepoint:syscalls:sys_enter_write"], "count": 2}),
        ],
        "a block on two probes"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn kernel_symbols_and_addresses() {
    let ctx = setup();
    let script = r#"BEGIN { printf("%s\n", ksym(kaddr("vfs_read"))); }
    kprobe:vfs_read /comm == "cat"/ {
        @[ksym(curtask->sched_class), ((struct task_struct *)kaddr("init_task"))->comm] = count();
    }"#;
    let run = ctx.trace(script).command("cat /etc/hostname").run();
    run.assert_ok();
    assert_eq!(run.printed, ["vfs_read\n"]);
    assert_eq!(
        run.value("@")["key"],
        json!(["fair_sched_class", "swapper/0"])
    );
}

#[test]
#[ignore = "needs a test VM"]
fn errors_signals_and_mac_addresses() {
    let ctx = setup();
    let script = r#"BEGIN { printf("%s, %s\n", strerror(13), signal_name(15)); }
    tracepoint:syscalls:sys_exit_openat /args.ret < 0 && comm == "cat"/ { @errors[strerror(args.ret)] = count(); }
    tracepoint:signal:signal_generate /comm == "sh" && args.sig == 10/ { @signals[signal_name(args.sig)] = count(); }
    kprobe:dev_get_stats { @macs[macaddr(args.dev->perm_addr), macaddr(args.dev->dev_addr)] = count(); }"#;
    let run = ctx.trace(script).command("cat /nonexistent").run();
    run.assert_ok();
    assert_eq!(run.printed, ["Permission denied, SIGTERM\n"]);
    assert_eq!(
        run.value("@errors")["key"],
        json!(["No such file or directory"])
    );
    let run = ctx
        .trace(script)
        .command("trap '' USR1; kill -USR1 $$")
        .run();
    run.assert_ok();
    assert_eq!(run.value("@signals")["key"], json!(["SIGUSR1"]));
    let run = ctx.trace(script).command("cat /proc/net/dev").run();
    run.assert_ok();
    let macs = run.sorted_entries("@macs");
    assert!(
        macs.iter()
            .any(|e| e["key"][1] == json!("00:00:00:00:00:00")),
        "the loopback interface's: {macs:?}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn cgroup_ids_and_paths() {
    let ctx = setup();
    let script = r#"BEGIN { printf("%s %s %s\n", cgroup_path(cgroupid("/system.slice")),
                           cgroup_path(cgroupid("/sys/fs/cgroup")), cgroup_path(123456789)); }
    tracepoint:syscalls:sys_exit_execve { @[cgroup_path(cgroup), cgroup == cgroupid("/")] = count(); }"#;
    let run = ctx.trace(script).command("cat /proc/self/cgroup").run();
    run.assert_ok();
    assert_eq!(run.printed, ["/system.slice / 123456789\n"]);
    let path = run.value("@")["key"][0].as_str().unwrap().to_string();
    assert!(path.starts_with("/user.slice/"), "ssh's session: {path}");
    let run = ctx
        .trace(r#"BEGIN { print(cgroupid("/no-such.slice")); }"#)
        .run();
    assert_eq!(run.refused()["code"], "probe-unverified");
}

#[test]
#[ignore = "needs a test VM"]
fn stack_frame_limits_and_styles() {
    let ctx = setup();
    // The stacks in each block come after a full one in the same scratch
    // space.
    let script = r#"kprobe:vfs_read /comm == "cat"/ {
        @full[kstack] = count();
        @two[kstack(2)] = count();
        @perf[kstack(perf, 3)] = count();
        @raw[kstack(raw, 1)] = count();
    }
    uprobe:libc:read /comm == "cat"/ { @user[ustack(perf, 1)] = count(); }"#;
    for flags in [&[][..], &["--build-ids"]] {
        let run = ctx
            .trace(script)
            .flags(flags.iter().copied())
            .command("cat /etc/hostname")
            .run();
        run.assert_ok();
        let frames = |map: &str| -> Vec<String> {
            let entry = &run.entries(map)[0]["key"][0]["frames"];
            let frames = entry.as_array().unwrap_or_else(|| panic!("{entry:?}"));
            frames
                .iter()
                .map(|f| f.as_str().unwrap().to_string())
                .collect()
        };
        assert!(frames("@full").len() > 3, "{:?}", frames("@full"));
        let two = frames("@two");
        assert_eq!(two.len(), 2);
        assert!(two[0].starts_with("vfs_read+"), "{two:?}");
        let perf = frames("@perf");
        assert_eq!(perf.len(), 3);
        assert!(perf[0].contains(" vfs_read+0x"), "{perf:?}");
        assert!(perf[0].ends_with(" ([kernel.kallsyms])"), "{perf:?}");
        let raw = frames("@raw");
        assert_eq!(raw.len(), 1);
        assert!(perf[0].starts_with(&raw[0]), "{raw:?} {perf:?}");
        let user = frames("@user");
        assert_eq!(user.len(), 1);
        // `cat` exits before its memory map can be read, so its frames can
        // only be named if the kernel recorded which file each one was in.
        let shown = if flags.is_empty() {
            " [unknown] ("
        } else {
            "read+0x0 ("
        };
        assert!(user[0].contains(shown), "{user:?}");
    }
}

#[test]
#[ignore = "needs a test VM"]
fn registers() {
    let ctx = setup();
    let (first, ret) = if ctx.vm.arch == "x86_64" {
        ("rdi", "rax")
    } else {
        ("x0", "x0")
    };
    let script = format!(
        r#"kprobe:vfs_read /comm == "cat"/ {{ @entry[reg("{first}") == args.file, ksym(reg("PC"))] = count(); }}
        kretprobe:vfs_read /comm == "cat"/ {{ @ret[reg("{ret}") == retval] = count(); }}
        uprobe:libc:read /comm == "cat"/ {{ @user[reg("{first}") == args.arg0, reg("SP") > 0] = count(); }}"#
    )
    .replace("PC", if first == "rdi" { "rip" } else { "pc" })
    .replace("SP", if first == "rdi" { "rsp" } else { "sp" });
    let run = ctx.trace(&script).command("cat /etc/hostname").run();
    run.assert_ok();
    let entry = &run.value("@entry")["key"];
    assert_eq!(entry[0], 1);
    let at = entry[1].as_str().unwrap();
    assert!(at.starts_with("vfs_read"), "{at}");
    assert_eq!(run.value("@ret")["key"], json!([1]));
    assert_eq!(run.value("@user")["key"], json!([1, 1]));
}

#[test]
#[ignore = "needs a test VM"]
fn user_and_kernel_pointers() {
    let ctx = setup();
    let script = r#"kprobe:do_sys_openat2 /str(uptr(args.filename)) == "/etc/hostname"/ {
        @open[str(args.filename), buf(uptr(args.filename) + 5, 4)] = count();
    }
    tracepoint:syscalls:sys_enter_openat { @comm[((struct task_struct *)kptr(curtask))->comm] = count(); }
    tracepoint:syscalls:sys_enter_clock_nanosleep {
        @sleep[((struct __kernel_timespec *)uptr(args.rqtp))->tv_nsec / 1000000] = count();
    }"#;
    let run = ctx.trace(script).command("cat /etc/hostname").run();
    run.assert_ok();
    assert_eq!(
        run.value("@open")["key"],
        json!(["", {"hex": "686f7374"}]),
        "a user pointer read as the kernel's gives nothing"
    );
    assert_eq!(run.value("@comm")["key"], json!(["cat"]));
    let run = ctx.trace(script).command("sleep 0.25").run();
    run.assert_ok();
    assert_eq!(run.value("@sleep")["key"], json!([250]));
}

#[test]
#[ignore = "needs a test VM"]
fn user_addresses() {
    let ctx = setup();
    let script = r#"uprobe:libc:read { @[usym(uaddr("read"))] = count(); }"#;
    let run = ctx.trace(script).command("cat /etc/hostname").run();
    let refused = run.refused();
    assert_eq!(refused["code"], "probe-unverified");
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("-p PID"), "{message}");
    // This is a separate process that reads twice a second.
    let pid = ctx.vm.out(
        "nohup sh -c 'while :; do read -r x < /etc/hostname; sleep 0.2; done' > /dev/null 2>&1 & echo $!",
    );
    let pid = pid.trim();
    let run = ctx
        .trace(script)
        .flags(["-p", pid, "--duration", "2s"])
        .run();
    ctx.vm.sh(&format!("kill {pid}"));
    run.assert_ok();
    let symbol = run.value("@")["key"][0].as_str().unwrap().to_string();
    assert!(symbol.contains("read+0x0 ("), "{symbol}");
}

#[test]
#[ignore = "needs a test VM"]
fn declared_maps_that_evict() {
    let ctx = setup();
    // This makes 777 distinct counts and keys on one thread, and as many
    // deletes.
    let script = |entries: u32| {
        format!(
            "let @last = lruhash({entries}); let @n = percpulruhash({entries});
             let @text = lruhash({entries}); let @gone = lruhash({entries});
             tracepoint:syscalls:sys_enter_read /args.count == 777/ {{
                 @reads = count(); @last[nsecs] = 1; @n[nsecs] = count();
                 @text[nsecs] = comm; $t = nsecs; @gone[$t] = 1; delete(@gone[$t]);
             }}"
        )
    };
    let small = ctx.trace(&script(20)).command(dd(3000)).run();
    small.assert_ok();
    assert_eq!(small.value("@reads")["count"], 3000);
    for name in ["@last", "@n", "@text"] {
        let map = small.last_map(name);
        assert_eq!(map["may_have_evicted"], true, "{name}: {map}");
        assert_eq!(map["failed_updates"], 0, "{name}");
        let left = small.entries(name).len();
        assert!((1..=20).contains(&left), "{name} holds {left} of 20");
    }
    // If there is room for every key, all of them are there and the map isn't
    // marked.
    let large = ctx.trace(&script(5000)).command(dd(3000)).run();
    large.assert_ok();
    for name in ["@last", "@n", "@text"] {
        assert!(
            large.last_map(name).get("may_have_evicted").is_none(),
            "{name}"
        );
        assert_eq!(large.entries(name).len(), 3000, "{name}");
    }
    let started = large.started();
    assert_eq!(started["maps"][0]["kind"], "percpuarray");
    let last = &started["maps"][1];
    assert_eq!(
        (
            &last["name"],
            &last["kind"],
            &last["max_entries"],
            &last["declared"]
        ),
        (
            &json!("@last"),
            &json!("lruhash"),
            &json!(5000),
            &json!(true)
        )
    );
}

#[test]
#[ignore = "needs a test VM"]
fn maps_that_evict_after_trunc_and_clear() {
    let ctx = setup();
    // Keys that were removed on purpose don't count as evictions.
    let run = ctx
        .trace(
            "let @cut = percpulruhash(5000); let @cleared = lruhash(5000);
             tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                 @cut[nsecs] = count(); @cleared[nsecs] = 1;
             }
             END { trunc(@cut, 5); clear(@cleared); }",
        )
        .command(dd(1000))
        .run();
    run.assert_ok();
    assert_eq!(run.entries("@cut").len(), 5);
    assert!(run.last_map("@cut").get("may_have_evicted").is_none());
    assert!(run.map("@cleared").is_none(), "nothing left to report");
}

#[test]
#[ignore = "needs a test VM"]
fn declared_sizes_override_map_entries() {
    let ctx = setup();
    let script = "let @small = percpuhash(8); let @big = hash(2000);
        tracepoint:syscalls:sys_enter_read /args.count == 777/ {
            @small[nsecs] = count(); @big[nsecs] = 1;
        }";
    let run = ctx
        .trace(script)
        .flags(["--map-entries", "16"])
        .command(dd(1000))
        .run();
    run.assert_ok();
    assert_eq!(run.entries("@small").len(), 8);
    assert_eq!(run.last_map("@small")["failed_updates"], 992);
    assert_eq!(run.entries("@big").len(), 1000);
    ctx.on(["check", "-e", script])
        .assert()
        .success()
        .stdout(contains("@small[uint] = count(), percpuhash(8)"))
        .stdout(contains("hash(2000)"));
    // The declared size still counts toward the memory limit.
    let run = ctx
        .trace("let @a = hash(16000000); kprobe:vfs_read { @a[tid] = 1; }")
        .run();
    assert_eq!(run.refused()["code"], "map-memory-limit");
}

#[test]
#[ignore = "needs a test VM"]
fn loops_through_maps_in_userspace() {
    let ctx = setup();
    let run = ctx
        .trace(
            r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                 @n = count(); @by[comm, args.fd] = sum(args.count); @last[tid] = comm;
                 @stacks[kstack(3)] = count(); @pairs[args.fd] = (pid, comm);
             }
             END {
                 for ($comm, $fd, $bytes) in @by { printf("%s %d %d\n", $comm, $fd, $bytes); }
                 for ($tid, $comm) in @last { printf("last %s\n", $comm); }
                 for ($stack, $n) in @stacks { printf("stack %d\n", $n); }
                 for ($fd, $who) in @pairs { printf("%d %s\n", $fd, $who.1); }
             }"#,
        )
        .command(dd(3))
        .run();
    run.assert_ok();
    assert_eq!(run.printed[0], "dd 0 2331\n");
    assert_eq!(run.printed[1], "last dd\n");
    assert_eq!(run.printed[2], "stack 3\n");
    assert_eq!(run.printed[3], "0 dd\n");
}

#[test]
#[ignore = "needs a test VM"]
fn map_loops_go_from_smallest_to_largest() {
    let ctx = setup();
    let run = ctx
        .trace(
            r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                 @reads = @reads + 1;
                 @by[@reads % 3] = sum(@reads);
             }
             END {
                 normalize(@by, 1000);
                 for ($k, $v) in @by {
                     if ($k == 1) { continue; }
                     printf("%d: %d\n", $k, $v);
                     if ($k == 2) { break; }
                     printf("%d again\n", $k);
                 }
                 clear(@by);
             }"#,
        )
        .command(dd(6))
        .run();
    run.assert_ok();
    // The sums are 1 + 4, 2 + 5 and 3 + 6, for the remainders 1, 2 and 0. They
    // aren't changed by `normalize()`.
    assert_eq!(run.printed, ["2: 7\n"]);
}

#[test]
#[ignore = "needs a test VM"]
fn loops_through_maps_in_probes() {
    let ctx = setup();
    // Each read adds an entry to each map, and each write loops through the
    // maps. They have integers, strings and tuples as values, and keys with
    // one and two parts.
    let run = ctx
        .trace(
            r#"let @lru = lruhash(100);
             tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                 @i = @i + 1; @ints[@i] = @i * 10; @strings[comm, @i] = comm;
                 @tuples[@i] = (@i, comm); @lru[@i] = @i;
             }
             tracepoint:syscalls:sys_enter_write /args.count == 777 && @i == 3/ {
                 for ($k, $v) in @ints { @sum = sum($k + $v); delete(@ints[$k]); }
                 for ($c, $i, $v) in @strings {
                     if ($i == 2) { continue; }
                     @found[$c, $v, $i] = count();
                 }
                 for ($k, $v) in @tuples { @parts[$v.1] = sum($v.0); }
                 for ($k, $v) in @lru { @passes = count(); break; }
                 for ($k, $v) in @lru { @passes = count(); return; }
                 @never = count();
             }"#,
        )
        .command(dd(3))
        .run();
    run.assert_ok();
    assert_eq!(run.value("@sum")["sum"], 66, "1 + 10 + 2 + 20 + 3 + 30");
    assert!(run.map("@ints").is_none(), "every entry was deleted");
    assert_eq!(
        run.sorted_entries("@found"),
        [
            json!({"key": ["dd", "dd", 1], "count": 1}),
            json!({"key": ["dd", "dd", 3], "count": 1}),
        ]
    );
    assert_eq!(run.entries("@parts"), [json!({"key": ["dd"], "sum": 6})]);
    assert_eq!(run.value("@passes")["count"], 2, "one before each leaves");
    assert!(run.map("@never").is_none(), "return left the block");
}

#[test]
#[ignore = "needs a test VM"]
fn exits_from_a_loop_through_a_map() {
    let ctx = setup();
    let run = ctx
        .trace(
            r#"tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                 @m[tid] = nsecs;
                 for ($k, $v) in @m { printf("once\n"); exit(); }
             }"#,
        )
        .command(dd(1000))
        .run();
    run.assert_ok();
    assert_eq!(run.finished()["reason"], "exit");
    assert_eq!(run.printed[0], "once\n");
}

#[test]
#[ignore = "needs a test VM"]
fn macros_expand_where_they_are_used() {
    let ctx = setup();
    let run = ctx
        .trace(
            r#"macro wanted(n) { n == 777 }
             macro bump($n, by) { $n += by; $n }
             macro keep(@m, key, value) {
                 $n = value;
                 @m[key] = sum(bump($n, 1));
             }
             macro show(name, @m) {
                 for ($k, $v) in @m { printf("%s %s %d\n", name, $k, $v); }
             }
             tracepoint:syscalls:sys_enter_read /wanted(args.count)/ {
                 $n = 5;
                 bump($n, 10);
                 keep(@a, comm, $n);
                 keep(@b, comm, args.count);
             }
             END { show("a", @a); show("b", @b); }"#,
        )
        .command(dd(3))
        .run();
    run.assert_ok();
    assert_eq!(run.printed, ["a dd 48\n", "b dd 2334\n"]);

    // This is the example in docs/language.md.
    let run = ctx
        .trace(
            r#"macro time($since, unit, @into) {
    if ($since != 0) { @into[comm] = hist((nsecs - $since) / unit); }
}
macro is_big(size) { size > 700 }

tracepoint:syscalls:sys_enter_read /is_big(args.count)/ { @start[tid] = nsecs; }
tracepoint:syscalls:sys_exit_read {
    $since = @start[tid];
    time($since, 1000, @us);
    delete(@start[tid]);
}
"#,
        )
        .command(dd(3))
        .run();
    run.assert_ok();
    assert_eq!(run.entries("@us")[0]["key"], json!(["dd"]));
}

#[test]
#[ignore = "needs a test VM"]
fn errors_in_macros_say_where_they_were_used() {
    let ctx = setup();
    let run = ctx
        .trace("macro half(e) {\n  $h = e / 2; $h\n}\nBEGIN {\n  @x = half(\"text\");\n}")
        .run();
    let error = &run.errors[0];
    assert_eq!(
        (&error["line"], &error["code"]),
        (&json!(5), &json!("type-mismatch")),
        "{error}"
    );
    let run = ctx
        .trace("macro early() {\n  $h = $g; $g = 1; $h\n}\nBEGIN {\n  @x = early();\n}")
        .run();
    let error = &run.errors[0];
    assert_eq!(error["line"], 2, "{error}");
    let notes = error["notes"].to_string();
    assert!(
        notes.contains("in macro `early`, used on line 5"),
        "{error}"
    );
}
