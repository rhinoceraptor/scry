//! Tests of each kind of probe, run on the VM: tracepoints with wildcards,
//! kernel functions (kprobe, kretprobe, fentry, fexit), user functions,
//! profiling, stacks and pairs. Every example script is also checked on the
//! VM.

use std::fs;
use std::path::Path;

use predicates::str::contains;
use regex::Regex;
use serde_json::{Value, json};

use crate::support::{Ctx, Job, Trace, VM_BIN, dd, quote, setup, skip};

/// A shell loop that keeps a CPU busy for a while. It runs in the traced
/// process itself, because dash runs builtins without forking.
const BUSY: &str = "i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done";

/// Returns every frame of every stack in a map's keys. The stack must be the
/// first part of the key.
fn frames(run: &Trace, map: &str) -> Vec<String> {
    stack_frames(run.entries(map).iter().map(|e| &e["key"][0]))
}

fn stack_frames<'a>(stacks: impl Iterator<Item = &'a Value>) -> Vec<String> {
    stacks
        .flat_map(|stack| stack["frames"].as_array().cloned().unwrap_or_default())
        .map(|frame| frame.as_str().unwrap_or_default().to_owned())
        .collect()
}

fn first<T>(items: &[T], n: usize) -> &[T] {
    &items[..n.min(items.len())]
}

#[test]
#[ignore = "needs a test VM"]
fn tracepoint_wildcards_and_probe() {
    let ctx = setup();
    let run = ctx
        .trace("tracepoint:syscalls:sys_enter_open* { @[probe] = count(); }")
        .command("cat /etc/hostname")
        .run();
    run.assert_ok();
    let probes = run.string_keys("@");
    assert!(
        probes.contains(&"tracepoint:syscalls:sys_enter_openat"),
        "openat is among: {probes:?}"
    );
    let matched = &run.started()["probes"];
    assert!(
        matched.as_array().is_some_and(|p| p.len() > 1),
        "the wildcard matched several probes: {matched}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn kprobe_and_kretprobe() {
    let ctx = setup();
    let script =
        "kprobe:vfs_read /args.count == 777/ { @calls = count(); @fd[args.file != 0] = count(); }
    kretprobe:vfs_read /retval == 777/ { @returns = count(); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.count("@calls"), 3, "calls");
    assert_eq!(run.keys("@fd"), [json!([1])], "a non-null file argument");
    assert_eq!(run.count("@returns"), 3, "returns");
}

#[test]
#[ignore = "needs a test VM"]
fn fentry_and_fexit_with_struct_members() {
    let ctx = setup();
    let script = "fentry:vfs_read /args.count == 777/ { @name[str(args.file->f_path.dentry->d_name.name)] = count(); }
    fexit:vfs_read /args.count == 777/ { @ret[retval] = count(); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(
        run.entries("@name"),
        [json!({"key": ["zero"], "count": 3})],
        "the file's name"
    );
    assert_eq!(
        run.entries("@ret"),
        [json!({"key": [777], "count": 3})],
        "retval"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn bpf_programs() {
    let ctx = setup();
    if !ctx.same_arch {
        skip!("the program this traces runs over SSH");
    }
    // Another run of scry, for this one to trace. It has a loop through a map,
    // so its program has BTF, and the body of the loop is a separate function.
    let traced = "tracepoint:syscalls:sys_enter_read /args.count == 777/ {
        @m[1] = 1; @m[2] = 1;
        for ($k, $v) in @m { @loops = count(); }
    }";
    let mut command = ctx.local();
    command
        .arg("run")
        .args(ctx.ssh_args("ssh"))
        .args(["--duration", "20s", "-e", traced]);
    let job = Job::start(command);
    job.wait_for("Attached");
    let listed = ctx
        .on(["probes", "fentry:bpf:*"])
        .output()
        .expect("ssh runs");
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    let program = listed
        .lines()
        .find_map(|line| line.strip_suffix(":scry_program"))
        .unwrap_or_else(|| panic!("scry's program isn't listed:\n{listed}"));

    let script = format!(
        "fentry:bpf:scry_program /comm == \"dd\"/ {{ @runs[probe, func] = count(); self->start = nsecs; }}
        fexit:bpf:scry_program /self->start/ {{ @took = max(nsecs - self->start); }}
        {program}:scry_map_element /comm == \"dd\"/ {{ @loops = count(); }}"
    );
    let run = ctx.trace(&script).command(dd(3)).run();
    run.assert_ok();
    let runs = run.value("@runs");
    assert_eq!(
        runs["key"],
        json!([format!("{program}:scry_program"), "scry_program"])
    );
    // The traced program runs for every read, which includes dd reading its
    // libraries.
    assert!(runs["count"].as_u64() >= Some(3), "{runs}");
    assert_eq!(run.value("@loops")["count"], 3 * 2);
    assert!(run.value("@took")["max"].as_u64() > Some(0));

    job.signal(libc::SIGINT);
    job.finish();
}

#[test]
#[ignore = "needs a test VM"]
fn kprobe_wildcards_and_func() {
    let ctx = setup();
    let run = ctx
        .trace("kprobe:vfs_rea* { @[func] = count(); }")
        .command(dd(2))
        .run();
    run.assert_ok();
    let funcs = run.string_keys("@");
    assert!(funcs.contains(&"vfs_read"), "vfs_read is among: {funcs:?}");
}

#[test]
#[ignore = "needs a test VM"]
fn kernel_module_functions() {
    let ctx = setup();
    let succeeds = |code: &str| ctx.vm.sh(code).status.success();
    let functions = "/sys/kernel/tracing/available_filter_functions";
    if !succeeds(&format!(
        "sudo grep -q 'virtio_queue_rq.*\\[virtio_blk\\]' {functions}"
    )) {
        // Ubuntu builds virtio_blk into the kernel, but tcp_diag is a module
        // with BTF. `ss -t` calls it for IPv4 and IPv6.
        if !succeeds("test -e /sys/kernel/btf/tcp_diag") {
            skip!("neither virtio_blk nor tcp_diag is a module with BTF on this VM");
        }
        tcp_diag(&ctx);
    } else if !succeeds("test -e /sys/kernel/btf/virtio_blk") {
        virtio_blk_without_btf(&ctx);
    } else {
        virtio_blk(&ctx);
    }
}

fn tcp_diag(ctx: &Ctx) {
    let sorted_keys = |run: &Trace| {
        let mut keys = run.keys("@");
        keys.sort_by_key(|k| k.as_array().unwrap().last().unwrap().as_u64());
        keys
    };
    let run = ctx
        .trace("kprobe:tcp_diag_dump { @[func, args.r->sdiag_family] = count(); }")
        .command("ss -t")
        .run();
    run.assert_ok();
    assert_eq!(
        sorted_keys(&run),
        [json!(["tcp_diag_dump", 2]), json!(["tcp_diag_dump", 10])],
        "calls by address family"
    );
    // Do the same with the name of the module in the probe.
    let run = ctx
        .trace("kprobe:tcp_diag:*_diag_dump { @[probe, args.r->sdiag_family] = count(); }")
        .command("ss -t")
        .run();
    run.assert_ok();
    assert_eq!(
        sorted_keys(&run),
        [
            json!(["kprobe:tcp_diag:tcp_diag_dump", 2]),
            json!(["kprobe:tcp_diag:tcp_diag_dump", 10])
        ],
        "calls by address family, naming the module"
    );
    ctx.on([
        "check",
        "--json",
        "-e",
        "kprobe:tcp_diag:vfs_read { @ = count(); }",
    ])
    .assert()
    .failure()
    .stdout(contains("probe-not-found"));
    ctx.on(["probes", "fentry:tcp_diag:tcp_diag_dump"])
        .assert()
        .success()
        .stdout(contains("fentry:tcp_diag:tcp_diag_dump"));
    // These are trampolines that are loaded with the module's BTF. The bounds
    // of the loop come from an argument, so it is a `bpf_loop` callback if the
    // kernel has that helper.
    let script = "fentry:tcp_diag:tcp_diag_dump { @[args.r->sdiag_family] = count(); for $i in 0..args.r->sdiag_family { @passes = count(); } }
        fexit:tcp_diag_dump { @exits = count(); }";
    let run = ctx.trace(script).command("ss -t").run();
    run.assert_ok();
    assert_eq!(
        sorted_keys(&run),
        [json!([2]), json!([10])],
        "fentry: calls by address family"
    );
    // For each call, the loop has as many passes as the number of its address
    // family.
    let passes: u64 = run
        .entries("@")
        .iter()
        .map(|e| e["key"][0].as_u64().unwrap() * e["count"].as_u64().unwrap())
        .sum();
    assert_eq!(run.count("@passes"), passes, "passes of the loop");
    assert_eq!(run.count("@exits"), run.count("@"), "fexit: returns");
}

/// Traces the whole VM while dd writes to disk. The writes skip the page
/// cache, so they reach the virtio_blk module at once. Its requests may come
/// from another process, so this can't trace only dd.
fn trace_disk_writes(ctx: &Ctx, script: &str) -> Trace {
    let file = "/var/tmp/scry-module-test";
    let code = format!(
        "(sleep 1; dd if=/dev/zero of={file} bs=4k count=20 oflag=direct status=none; sync; rm -f {file}; sync) & sudo {VM_BIN} run --json --duration 3s -e {}; wait",
        quote(script)
    );
    Trace::from(ctx.vm.sh(&code))
}

fn virtio_blk_without_btf(ctx: &Ctx) {
    // Without the module's BTF, the function can still be traced by name, but
    // the types of its arguments aren't known.
    let run = trace_disk_writes(ctx, "kprobe:virtio_queue_rq { @ = count(); }");
    run.assert_ok();
    assert!(run.count("@") > 0, "calls were counted");
    ctx.on([
        "check",
        "--json",
        "-e",
        "kprobe:virtio_queue_rq { @[args.hctx] = count(); }",
    ])
    .assert()
    .stdout(contains("module `virtio_blk` has no BTF on this host"));
}

fn virtio_blk(ctx: &Ctx) {
    // This casts to the driver's own struct, using the module's types. Recent
    // kernels send batches through virtio_queue_rqs, and a flush through
    // virtio_queue_rq.
    let run = trace_disk_writes(
        ctx,
        "kprobe:virtio_queue_rq* { @[func] = count(); }
        kprobe:virtio_queue_rq { @vqs[((struct virtio_blk *)args.hctx->queue->queuedata)->num_vqs] = count(); }",
    );
    run.assert_ok();
    let funcs = run.string_keys("@");
    assert!(
        funcs.contains(&"virtio_queue_rq"),
        "virtio_queue_rq is among: {funcs:?}"
    );
    let cpus: u64 = ctx.vm.out("nproc").trim().parse().unwrap();
    let vqs: Vec<u64> = run
        .keys("@vqs")
        .iter()
        .map(|k| k[0].as_u64().unwrap())
        .collect();
    assert!(
        vqs.iter().all(|n| (1..=cpus).contains(n)),
        "a queue count from 1 to {cpus}: {vqs:?}"
    );
    let run = trace_disk_writes(ctx, "fentry:virtio_queue_rq { @ = count(); }");
    run.assert_ok();
    assert!(run.count("@") > 0, "fentry: calls were counted");
}

#[test]
#[ignore = "needs a test VM"]
fn array_and_pointer_indexes() {
    let ctx = setup();
    // dd reads 777 bytes from fd 0 and writes them to fd 1, 3 times. The count
    // of read(fd, buf, count) is in args[2]. A system call with fewer
    // arguments has an old register value there, so also check the number of
    // the system call.
    let read = ctx.vm.read_syscall();
    // The inline name in the dentry has been in a union since 6.14.
    let has_iname = ctx
        .on([
            "check",
            "--json",
            "-e",
            "kprobe:vfs_read { @[args.file->f_path.dentry->d_iname[0]] = count(); }",
        ])
        .output()
        .unwrap()
        .status
        .success();
    let inline = if has_iname {
        "d_iname"
    } else {
        "d_shortname.string"
    };
    let script = "tracepoint:raw_syscalls:sys_enter /args.args[2] == 777 && (args.id == READ || args.id == WRITE)/ { @fd[args.args[0]] = count(); }
        kprobe:vfs_read /args.count == 777/ { @name[args.file->f_path.dentry->INLINE[0], args.file->f_path.dentry->d_name.name[1]] = count(); }"
        .replace("READ", &read.to_string())
        .replace("WRITE", &(read + 1).to_string())
        .replace("INLINE", inline);
    let run = ctx.trace(&script).command(dd(3)).run();
    run.assert_ok();
    let by_fd: Vec<Value> = run
        .entries("@fd")
        .iter()
        .map(|e| json!([e["key"][0], e["count"]]))
        .collect();
    assert_eq!(
        by_fd,
        [json!([0, 3]), json!([1, 3])],
        "reads from fd 0 and writes to fd 1"
    );
    // For /dev/zero, 'z' is read from the inline name in the dentry, and 'e'
    // through the pointer to the name.
    assert_eq!(
        run.keys("@name"),
        [json!([122, 101])],
        "the file's name, by index"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn bitfields_in_kernel_structs() {
    let ctx = setup();
    // A TCP socket with SO_RCVBUF set connects to a closed port. sk_kern_sock
    // is a 1-bit field, which is 0 for a user's socket. sk_userlocks has 4
    // bits on 5.10 and a whole byte on later kernels. SO_RCVBUF sets
    // SOCK_RCVBUF_LOCK in it, which is 2. Newer kernels also set
    // SOCK_CONNECT_BIND, which is 16, so only the low 4 bits are compared.
    let python = "import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
try:
    s.connect(('127.0.0.1', 1))
except OSError:
    pass";
    let run = ctx
        .trace("kprobe:tcp_connect { @[args.sk->sk_userlocks & 15, args.sk->sk_kern_sock, args.sk->sk_no_check_tx] = count(); }")
        .command(format!("exec python3 -c {}", quote(python)))
        .run();
    run.assert_ok();
    assert_eq!(run.keys("@"), [json!([2, 0, 0])], "the socket's lock bits");
}

#[test]
#[ignore = "needs a test VM"]
fn kernel_struct_casts() {
    let ctx = setup();
    let run = ctx
        .trace("kprobe:vfs_read /args.count == 777/ { @[((struct file *)args.file)->f_flags & 3] = count(); }")
        .command(dd(1))
        .run();
    run.assert_ok();
    // /dev/zero is opened read-only: O_RDONLY is 0.
    assert_eq!(run.keys("@"), [json!([0])], "f_flags & O_ACCMODE");
}

#[test]
#[ignore = "needs a test VM"]
fn uprobe_and_uretprobe_on_libc() {
    let ctx = setup();
    let script = "uprobe:libc:malloc { @calls = count(); @size = max(args.arg0); }
    uretprobe:libc:malloc { @ok[retval != 0] = count(); }";
    let run = ctx.trace(script).command("ls /").run();
    run.assert_ok();
    assert!(run.count("@calls") > 0, "malloc was called");
    assert!(
        run.value("@size")["max"].as_u64().unwrap() > 0,
        "malloc sizes"
    );
    assert_eq!(run.keys("@ok"), [json!([1])], "malloc returned memory");
}

#[test]
#[ignore = "needs a test VM"]
fn probes_inside_functions() {
    let ctx = setup();
    // The position of the second instruction of vfs_read depends on the
    // kernel, so use the first offset that the kernel accepts.
    let traced = (1..16).find_map(|at| {
        let script =
            format!("kprobe:vfs_read+{at} {{ @[func, probe] = count(); }} kprobe:vfs_read {{ @calls = count(); }}");
        let run = ctx.trace(&script).command(dd(3)).run();
        run.output.status.success().then_some((at, run))
    });
    let (at, run) = traced.expect("an instruction in the first 16 bytes");
    let entries = run.entries("@");
    assert_eq!(
        entries[0]["key"],
        json!(["vfs_read", format!("kprobe:vfs_read+{at:#x}")])
    );
    assert!(entries[0]["count"].as_u64().unwrap() >= 3, "{entries:?}");

    // Probe malloc by its address in the file, which must give the same
    // results.
    let libc = ctx.vm.out("readlink -f /lib/*-linux-gnu/libc.so.6");
    let libc = libc.trim();
    let symbols = ctx.vm.out(&format!(
        "python3 -c 'import ctypes; l = ctypes.CDLL(\"{libc}\"); a = ctypes.cast(l.malloc, ctypes.c_void_p).value; m = [r.split() for r in open(\"/proc/self/maps\") if r.rstrip().endswith(\"{libc}\")]; print(hex(a - int(m[0][0].split(\"-\")[0], 16)))'"
    ));
    let address = symbols.trim();
    let script = format!(
        "uprobe:{libc}:{address} {{ @address = count(); }} uprobe:{libc}:malloc {{ @name = count(); }}"
    );
    let run = ctx.trace(&script).command("ls /").run();
    run.assert_ok();
    assert!(run.count("@name") > 0, "malloc was called");
    assert_eq!(run.count("@address"), run.count("@name"), "at {address}");
}

#[test]
#[ignore = "needs a test VM"]
fn uprobes_on_libraries_the_dynamic_linkers_cache_names() {
    let ctx = setup();
    // This directory with a copy of libz is only listed in ld.so.conf.d. The
    // dynamic linker's cache then has it as libz.so.1.
    let dir = "/opt/scry-test-lib";
    let libz = ctx.vm.out("readlink -f /lib/*-linux-gnu/libz.so.1");
    let libz = libz.trim();
    ctx.vm.will_undo(&format!(
        "rm -rf {dir} /etc/ld.so.conf.d/0-scry-test.conf; ldconfig"
    ));
    ctx.vm.out(&format!(
        "sudo mkdir {dir} && sudo cp {libz} {dir}/libz.so.1 && echo {dir} | sudo tee /etc/ld.so.conf.d/0-scry-test.conf >/dev/null && sudo ldconfig"
    ));
    let cached = ctx.vm.out("ldconfig -p | grep 'libz.so.1 '");
    let plan = ctx.check_json(["-e", "uprobe:libz:inflate { @ = count(); }"]);
    ctx.vm.undo();
    assert!(cached.contains(dir), "the cache names {dir}:\n{cached}");
    assert_eq!(
        plan["probes"],
        json!([format!("uprobe:{dir}/libz.so.1:inflate")]),
        "the probe"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn uprobes_on_files_matching_a_wildcard() {
    let ctx = setup();
    let run = ctx
        .trace("uprobe:/usr/lib/*-linux-gnu/libc.so.?:malloc { @[probe] = count(); }")
        .command("ls /")
        .run();
    run.assert_ok();
    let probes = run.string_keys("@");
    assert_eq!(probes.len(), 1, "one libc: {probes:?}");
    let pattern = Regex::new(r"^uprobe:/usr/lib/[a-z0-9_]+-linux-gnu/libc\.so\.6:malloc$").unwrap();
    assert!(pattern.is_match(probes[0]), "the probe: {}", probes[0]);
}

#[test]
#[ignore = "needs a test VM"]
fn profile() {
    let ctx = setup();
    let run = ctx
        .trace("profile:hz:199 { @[comm] = count(); @cpus[cpu < 4096] = count(); }")
        .command(BUSY)
        .run();
    run.assert_ok();
    assert!(run.count("@") > 0, "samples of the busy shell");
    assert_eq!(run.keys("@cpus"), [json!([1])], "cpu");
}

#[test]
#[ignore = "needs a test VM"]
fn flamegraph_folds_a_commands_stacks() {
    let ctx = setup();
    let output = ctx
        .on(["flamegraph", "--folded", "-c", BUSY])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    // The only output is for the busy shell: its name, its frames and a count.
    let line = Regex::new(r"^sh(;[^;]+)* [1-9][0-9]*$").unwrap();
    assert!(!stdout.is_empty(), "no samples: {stderr}");
    assert!(stdout.lines().all(|l| line.is_match(l)), "{stdout}");
}

#[test]
#[ignore = "needs a test VM"]
fn flamegraph_draws_an_svg() {
    let ctx = setup();
    let path = "/tmp/scry-test-flamegraph.svg";
    ctx.vm.will_undo(&format!("rm -f {path}"));
    ctx.on(["flamegraph", "-o", path, "-c", BUSY])
        .assert()
        .success()
        .stderr(contains(format!("wrote {path}: ")));
    let svg = ctx.vm.out(&format!("sudo cat {path}"));
    assert!(svg.starts_with("<?xml"), "{svg}");
    assert!(svg.contains(r#"<g data-name="sh""#), "{svg}");
    assert!(svg.trim_end().ends_with("</svg>"), "{svg}");
    ctx.vm.undo();
}

#[test]
#[ignore = "needs a test VM"]
fn flamegraph_without_samples_leaves_no_file() {
    let ctx = setup();
    let path = "/tmp/scry-test-empty.svg";
    ctx.vm.will_undo(&format!("rm -f {path}"));
    // At 1 Hz, the first sample would be after a second, when the command has
    // already exited.
    ctx.on([
        "flamegraph",
        "--hz",
        "1",
        "-o",
        path,
        "-c",
        "exec sleep 0.2",
    ])
    .assert()
    .failure()
    .stderr(contains("no samples were recorded"));
    assert_eq!(
        ctx.vm.out(&format!("ls {path} 2>/dev/null || echo gone")),
        "gone\n"
    );
    ctx.vm.undo();
}

#[test]
#[ignore = "needs a test VM"]
fn kernel_stacks() {
    let ctx = setup();
    let run = ctx
        .trace("kprobe:vfs_read /args.count == 777/ { @[kstack] = count(); }")
        .command(dd(2))
        .run();
    run.assert_ok();
    let frames = frames(&run, "@");
    assert!(
        frames.iter().any(|f| f.contains("read")),
        "a frame names a read function: {frames:?}"
    );
    let lost: Vec<&Value> = run
        .entries("@")
        .iter()
        .filter(|e| !e["key"][0]["lost"].is_null())
        .collect();
    assert!(lost.is_empty(), "lost stacks: {lost:?}");
}

#[test]
#[ignore = "needs a test VM"]
fn user_stacks() {
    let ctx = setup();
    // Frames are named from the memory map of the process, which is read once
    // a second, so the process has to run for at least that long.
    let run = ctx
        .trace("uprobe:libc:malloc { @[ustack] = count(); }")
        .command("sleep 1.5")
        .run();
    run.assert_ok();
    let frames = frames(&run, "@");
    assert!(
        frames.iter().any(|f| f.contains("malloc")),
        "a frame names malloc: {:?}",
        first(&frames, 10)
    );
}

#[test]
#[ignore = "needs a test VM"]
fn user_stacks_of_short_lived_processes_by_build_id() {
    let ctx = setup();
    // ls exits long before its memory map would be read, so its frames can
    // only be named through build IDs.
    let script = "uprobe:libc:malloc { @[ustack] = count(); }";
    let run = ctx.trace(script).command("ls /").run();
    run.assert_ok();
    let unnamed = frames(&run, "@");
    assert!(
        unnamed.iter().all(|f| !f.contains("malloc+")),
        "without build IDs, no names: {:?}",
        first(&unnamed, 5)
    );
    let run = ctx
        .trace(script)
        .command("ls /")
        .flags(["--build-ids"])
        .run();
    run.assert_ok();
    let named = frames(&run, "@");
    let malloc = Regex::new(r"^malloc\+0x0 \(/.*libc").unwrap();
    assert!(
        named.iter().any(|f| malloc.is_match(f)),
        "a frame names malloc: {:?}",
        first(&named, 10)
    );
}

#[test]
#[ignore = "needs a test VM"]
fn user_stacks_from_before_an_exec() {
    let ctx = setup();
    // The shell opens /dev/null for 1.5s, which is long enough for its memory
    // map to be read. It then becomes sleep, which is still running when the
    // run ends. The stacks must be named from the memory map of the shell
    // rather than that of sleep.
    let workload = "for i in 1 2 3 4 5 6; do echo > /dev/null; sleep 0.25; done; exec sleep 10";
    let run = ctx
        .trace(r#"tracepoint:syscalls:sys_enter_openat /comm == "sh"/ { @[ustack] = count(); }"#)
        .command(workload)
        .flags(["--duration", "3s"])
        .run();
    run.assert_ok();
    let frames = frames(&run, "@");
    let in_libc = Regex::new(r"\+0x[0-9a-f]+ \(/.*libc").unwrap();
    assert!(
        frames.iter().any(|f| in_libc.is_match(f)),
        "a frame names a libc function: {:?}",
        first(&frames, 10)
    );
    assert!(
        frames.iter().all(|f| !f.ends_with("/sleep)")),
        "no frame is named from sleep: {:?}",
        first(&frames, 10)
    );
}

#[test]
#[ignore = "needs a test VM"]
fn user_stacks_of_different_programs_at_one_path() {
    let ctx = setup();
    // Copies of bash and python3 are bind-mounted at the same path in separate
    // mount namespaces, as could happen with two containers. The frames of
    // each must be named from its own file.
    let dir = "/opt/scry-test-samepath";
    let app = format!("{dir}/bin/app");
    ctx.vm.will_undo(&format!("pkill -f {dir}; rm -rf {dir}"));
    ctx.vm.out(&format!(
        r#"sudo mkdir -p {dir}/bin && sudo touch {app} && sudo cp /usr/bin/bash {dir}/bash && sudo cp "$(readlink -f /usr/bin/python3)" {dir}/python"#
    ));
    let start = |program: &str, code: &str| -> u64 {
        let inner = format!(
            "mount --bind {dir}/{program} {app} && exec {app} -c {}",
            quote(code)
        );
        let outer = format!(
            "unshare -m sh -c {} >/dev/null 2>&1 & echo $!",
            quote(&inner)
        );
        ctx.vm
            .out(&format!("sudo sh -c {}", quote(&outer)))
            .trim()
            .parse()
            .unwrap()
    };
    let bash = start(
        "bash",
        "end=$((SECONDS + 6)); while [ $SECONDS -lt $end ]; do x=$x.; [ ${#x} -gt 5000 ] && x=; done",
    );
    let python = start(
        "python",
        "import time\nend = time.time() + 6\nwhile time.time() < end: l = [str(i) for i in range(2000)]",
    );
    let run = ctx
        .trace(r#"uprobe:libc:malloc /comm == "app"/ { @[pid, ustack] = count(); }"#)
        .flags(["--duration", "2s"])
        .run();
    ctx.vm.undo();
    run.assert_ok();
    let frames_of = |pid: u64| {
        stack_frames(
            run.entries("@")
                .iter()
                .filter(|e| e["key"][0] == pid)
                .map(|e| &e["key"][1]),
        )
    };
    let (bash_frames, python_frames) = (frames_of(bash), frames_of(python));
    // Ubuntu before 24.04 builds without frame pointers, so the stack walk
    // doesn't get past malloc into the code of the programs.
    let walked = |frames: &[String]| frames.iter().any(|f| f.ends_with("bin/app)"));
    if !walked(&bash_frames) || !walked(&python_frames) {
        skip!("bash and python3 here aren't built with frame pointers");
    }
    let in_app = Regex::new(r"\+0x[0-9a-f]+ \(/opt/scry-test-samepath/bin/app\)").unwrap();
    let python_name = Regex::new(r"^_?Py").unwrap();
    let named_in_app = |frames: &[String]| -> Vec<String> {
        frames
            .iter()
            .filter(|f| in_app.is_match(f))
            .cloned()
            .collect()
    };
    let bash_named = named_in_app(&bash_frames);
    let python_named = named_in_app(&python_frames);
    assert!(
        !bash_named.is_empty(),
        "bash frames are named: {:?}",
        first(&bash_frames, 10)
    );
    assert!(
        bash_named.iter().all(|f| !python_name.is_match(f)),
        "bash frames aren't named from python: {:?}",
        first(&bash_named, 10)
    );
    assert!(
        python_named.iter().any(|f| python_name.is_match(f)),
        "python frames are named from python: {:?}",
        first(&python_named, 10)
    );
}

#[test]
#[ignore = "needs a test VM"]
fn pairs_with_kept_values() {
    let ctx = setup();
    let script = "pair r[tid] = kprobe:vfs_read with { n = args.count } -> kretprobe:vfs_read
    r:end /r.n == 777/ { @n[r.n] = count(); @ns = hist(r.ns); @slow = max(r.ns); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(
        run.entries("@n"),
        [json!({"key": [777], "count": 3})],
        "matched pairs"
    );
    let durations: u64 = run.value("@ns")["hist"]
        .as_array()
        .unwrap()
        .iter()
        .map(|bucket| bucket["count"].as_u64().unwrap())
        .sum();
    assert_eq!(durations, 3, "durations");
    assert!(
        run.value("@slow")["max"].as_u64().unwrap() > 0,
        "a duration over 0ns"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn pairs_across_tracepoints_and_open() {
    let ctx = setup();
    // glibc's sleep calls clock_nanosleep.
    let script = "pair s[tid] = tracepoint:syscalls:sys_enter_clock_nanosleep -> tracepoint:syscalls:sys_exit_clock_nanosleep
    s:end { @done = count(); }
    interval:ms:500 { print(open(s)); exit(); }";
    let run = ctx.trace(script).command("sleep 5").run();
    run.assert_ok();
    let open = run.value("open(s)");
    let age = open["age_ns"].as_u64().unwrap();
    assert!(age > 100_000_000, "the open pair's age: {age}ns");
    assert_eq!(run.finished()["reason"], "exit");
}

#[test]
#[ignore = "needs a test VM"]
fn nested_pairs() {
    let ctx = setup();
    // The shell waits for each child in turn. wait4 doesn't nest, but a nested
    // pair must still match each start with its end.
    let script = "pair nested w[tid] = tracepoint:syscalls:sys_enter_wait4 -> tracepoint:syscalls:sys_exit_wait4
    w:end { @n = count(); }
    tracepoint:syscalls:sys_exit_wait4 { @exits = count(); }";
    let run = ctx
        .trace(script)
        .command("/bin/true; /bin/true; /bin/true")
        .run();
    run.assert_ok();
    assert!(run.count("@exits") >= 3, "a wait for each child");
    assert_eq!(run.count("@n"), run.count("@exits"), "matched waits");
    assert_eq!(run.pair("w"), None, "pair losses");
}

#[test]
#[ignore = "needs a test VM"]
fn pair_starts_read_from_other_probes() {
    let ctx = setup();
    // vfs_read runs inside each of dd's reads, while the pairs have open
    // starts.
    let script = r#"pair r[tid] = tracepoint:syscalls:sys_enter_read /args.count == 777/ with { fd = args.fd, who = comm } -> tracepoint:syscalls:sys_exit_read
    pair nested n[tid] = tracepoint:syscalls:sys_enter_read /args.count == 777/ with { bytes = args.count } -> tracepoint:syscalls:sys_exit_read
    r:end { @ended = count(); }
    kprobe:vfs_read /has_key(r[tid])/ {
        @inside[r[tid].who] = count();
        @fd = max(r[tid].fd + 10);
        @started = min(r[tid].ns > 0);
        @bytes = max(n[tid].bytes);
    }
    kprobe:vfs_read /!has_key(r[tid]) && comm == "dd"/ { @outside = count(); }"#;
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.count("@ended"), 3, "the pair still ends");
    assert_eq!(
        run.entries("@inside"),
        [json!({"key": ["dd"], "count": 3})],
        "the kept string"
    );
    assert_eq!(run.value("@fd")["max"], 10, "the kept fd");
    assert_eq!(run.value("@started")["min"], 1, "time since the start");
    assert_eq!(
        run.value("@bytes")["max"],
        777,
        "a nested pair's latest start"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn usdt() {
    let ctx = setup();
    // Ubuntu's libc has USDT probes. mallopt() passes its arguments, a signed
    // int and an int, to libc:memory_mallopt.
    let found = ctx
        .on(["probes", "usdt:libc:memory_mallopt"])
        .output()
        .unwrap();
    if !found.status.success() || !String::from_utf8_lossy(&found.stdout).contains("memory_mallopt")
    {
        skip!("this VM's libc has no USDT probes");
    }
    let python = format!(
        "exec python3 -c {}",
        quote("import ctypes; ctypes.CDLL(None).mallopt(-1, 12345)")
    );
    let script = "usdt:libc:memory_mallopt { @[args.arg0, args.arg1] = count(); }
    usdt:libc:memory_mallopt_* { @any = count(); }";
    let run = ctx.trace(script).command(&python).run();
    run.assert_ok();
    assert_eq!(
        run.entries("@"),
        [json!({"key": [-1, 12345], "count": 1})],
        "mallopt's arguments"
    );
    assert!(run.count("@any") >= 1, "a probe matching a wildcard fired");

    // The second argument of memory_mallopt_trim_threshold is `8@mp_(%rip)`, a
    // static variable whose name is only in libc's debug symbols. Without
    // those, the probe is refused with an error that explains this.
    let script = "usdt:libc:memory_mallopt_trim_threshold { @[args.arg1] = count(); }";
    let run = ctx.trace(script).command(&python).run();
    if run.output.status.success() {
        assert_eq!(
            run.entries("@"),
            [json!({"key": [12345], "count": 1})],
            "mp_.trim_threshold"
        );
    } else {
        let message = run
            .errors
            .first()
            .and_then(|e| e["message"].as_str())
            .unwrap_or_default();
        assert!(message.contains("debug symbols"), "the error: {message}");
    }
}

#[test]
#[ignore = "needs a test VM"]
fn raw_tracepoints() {
    let ctx = setup();
    // This traces the same exits with both kinds of tracepoint. The raw one
    // also gets the task.
    let script =
        "rawtracepoint:sched_process_exit { @raw[args.p->comm, args.p->tgid == pid] = count(); }
        tracepoint:sched:sched_process_exit { @cooked[args.comm] = count(); }";
    let run = ctx.trace(script).command("/bin/true").run();
    run.assert_ok();
    assert_eq!(
        run.entries("@raw"),
        [json!({"key": ["true", 1], "count": 1})],
        "the exit of the command"
    );
    assert_eq!(run.count("@cooked"), 1, "the tracepoint fired as well");
    ctx.on(["probes", "-v", "rawtracepoint:sched_process_exit"])
        .assert()
        .success()
        .stdout(contains("struct task_struct *"));
}

#[test]
#[ignore = "needs a test VM"]
fn raw_tracepoints_in_modules() {
    let ctx = setup();
    if ctx
        .vm
        .sh("sudo modprobe bridge && test -e /sys/kernel/btf/bridge")
        .status
        .success()
    {
        ctx.vm
            .will_undo("ip link del scry-dummy; ip link del scry-bridge");
        ctx.vm.out("sudo ip link add scry-bridge type bridge && sudo ip link add scry-dummy type dummy && sudo ip link set scry-dummy master scry-bridge");
    } else {
        skip!("this VM has no bridge module with BTF");
    }
    // The kernel does this work in the process that reads the iterator.
    let run = ctx
        .trace("rawtracepoint:br_fdb_add { @[args.dev->name] = count(); }")
        .command("bridge fdb add 02:00:00:00:00:01 dev scry-dummy master static")
        .run();
    ctx.vm.undo();
    run.assert_ok();
    assert_eq!(
        run.entries("@"),
        [json!({"key": ["scry-dummy"], "count": 1})],
        "the entry added"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn iterates_tasks() {
    let ctx = setup();
    // The block runs once, after BEGIN, and then the run ends by itself.
    // Compare the tasks with /proc. Others may start or exit in the meantime.
    let listed: i64 = ctx
        .vm
        .out("ls -d /proc/[0-9]*/task/* | wc -l")
        .trim()
        .parse()
        .unwrap();
    let run = ctx
        .trace(
            "BEGIN { printf(\"first\\n\"); }
             iter:task { @all = count(); }
             iter:task /args.task->pid == 1/ { @init[args.task->comm, args.task->tgid] = count(); }",
        )
        .run();
    run.assert_ok();
    let all = run.count("@all") as i64;
    assert!((all - listed).abs() < 40, "{all} tasks, {listed} in /proc");
    assert_eq!(
        run.entries("@init"),
        [json!({"key": ["systemd", 1], "count": 1})]
    );
    // There are many times more events than fit in the ring buffer, and none
    // are lost.
    let run = ctx
        .trace(
            "iter:task { @n = count(); for $i in 0..100 {
                printf(\"%d %s %d\\n\", $i, args.task->comm, args.task->pid);
                printf(\"%d %s %d\\n\", $i, args.task->comm, args.task->pid);
             } }",
        )
        .args(["--max-events", "1000000"])
        .run();
    run.assert_ok();
    let printed = run.printed.len() as u64;
    assert_eq!(printed, 200 * run.count("@n"), "every line came");
    let run = ctx
        .trace("iter:task { printf(\"%d\\n\", args.task->pid); exit(); }")
        .run();
    run.assert_ok();
    assert_eq!(run.printed.len(), 1, "exit() stops the rest");
}

#[test]
#[ignore = "needs a test VM"]
fn iterates_files_and_mappings() {
    let ctx = setup();
    // This is limited to process 1, whose open files are links in /proc.
    let run = ctx
        .trace("iter:task_file { @[args.task->tgid, path(args.file->f_path, 96)] = count(); }")
        .args(["-p", "1"])
        .run();
    run.assert_ok();
    let entries = run.entries("@");
    assert!(entries.iter().all(|e| e["key"][0] == 1), "{entries:?}");
    assert!(
        entries.iter().any(|e| e["key"][1] == "/dev/null"),
        "{entries:?}"
    );
    let run = ctx
        .trace(
            "iter:task_vma /args.vma->vm_file != 0/ {
                 @[path(args.vma->vm_file->f_path)] = count();
             }",
        )
        .args(["-p", "1"])
        .run();
    run.assert_ok();
    let program = ctx.vm.out("sudo readlink /proc/1/exe");
    let entries = run.entries("@");
    assert!(
        entries.iter().any(|e| e["key"][0] == program.trim()),
        "{entries:?}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn software_events() {
    let ctx = setup();
    // Each cat causes at least a few dozen page faults, and the sleep of each
    // dd causes a context switch.
    let script = r#"software:page-faults:1 { @faults = count(); }
        software:faults:10 { @tenth = count(); }
        software:context-switches:1 { @switches = count(); }
        software:cpu-clock { @clock = count(); }"#;
    let run = ctx
        .trace(script)
        .command(format!("sleep 0.1; {BUSY}; sleep 0.1"))
        .run();
    run.assert_ok();
    let faults = run.count("@faults");
    assert!(faults > 10, "{faults} page faults");
    assert!(
        run.count("@switches") >= 2,
        "the shell waited for each sleep"
    );
    assert!(run.count("@clock") > 0, "the clock sampled the busy shell");
    // This is every tenth fault on each CPU, regardless of which processes
    // caused the others.
    assert!(run.count("@tenth") <= faults, "a tenth of {faults}");
    assert_eq!(
        run.started()["probes"][0],
        json!("software:page-faults:1"),
        "the probe's name"
    );
    ctx.on(["probes", "software:"])
        .assert()
        .success()
        .stdout(contains("software:context-switches:1000"));
}

#[test]
#[ignore = "needs a test VM"]
fn hardware_events() {
    let ctx = setup();
    let run = ctx
        .trace("hardware:cycles { @ = count(); }")
        .command(BUSY)
        .run();
    // Most VMs have no hardware counters, and then the run says so.
    if !run.output.status.success() {
        let stdout = run.stdout().to_string();
        assert!(
            stdout.contains("this machine can't count it"),
            "the reason: {stdout}"
        );
        skip!("this VM has no hardware counters");
    }
    assert!(run.count("@") > 0, "the busy shell used cycles");
}

#[test]
#[ignore = "needs a test VM"]
fn profile_and_interval_spellings() {
    let ctx = setup();
    let script = r#"profile:ms:5 { @ms = count(); } profile:99hz { @hz = count(); }
    interval:s:1 { printf("s\n"); } interval:1s { printf("1s\n"); }"#;
    let run = ctx.trace(script).command(BUSY).run();
    run.assert_ok();
    assert!(run.count("@ms") > 0, "profile:ms:5 sampled the busy shell");
    assert!(run.count("@hz") > 0, "profile:99hz sampled it");
}

#[test]
#[ignore = "needs a test VM"]
fn ntop_of_ipv4_and_ipv6_addresses() {
    let ctx = setup();
    // These are TCP connections to closed ports on 127.0.0.1 and ::1.
    let python = "import socket
for family, address in [(socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')]:
    try:
        socket.socket(family).connect((address, 1))
    except OSError:
        pass";
    let script = "kprobe:tcp_connect /args.sk->__sk_common.skc_family == 2/ { @v4[ntop(args.sk->__sk_common.skc_daddr)] = count(); }
    kprobe:tcp_connect /args.sk->__sk_common.skc_family == 10/ { @v6[ntop(args.sk->__sk_common.skc_v6_daddr)] = count(); }";
    let run = ctx
        .trace(script)
        .command(format!("exec python3 -c {}", quote(python)))
        .run();
    run.assert_ok();
    assert_eq!(
        run.entries("@v4"),
        [json!({"key": ["127.0.0.1"], "count": 1})],
        "an IPv4 address"
    );
    assert_eq!(
        run.entries("@v6"),
        [json!({"key": ["::1"], "count": 1})],
        "an IPv6 address from a 16-byte struct"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn pairs_with_a_key_on_each_side_and_several_handlers() {
    let ctx = setup();
    // Each of dd's reads of 777 bytes ends when it writes them. The start and
    // end are matched by the byte count on each side.
    let script = "pair rw = tracepoint:syscalls:sys_enter_read[args.count] /args.count == 777/ with { fd = args.fd } -> tracepoint:syscalls:sys_enter_write[args.count]
    rw:end { @all = count(); }
    rw:end /rw.fd == 0 && args.fd == 1/ { @from_stdin = count(); }
    rw:end /rw.fd != 0/ { @never = count(); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.count("@all"), 3, "every handler without a predicate");
    assert_eq!(
        run.count("@from_stdin"),
        3,
        "a handler with a predicate on both sides' values"
    );
    assert!(
        run.map("@never").is_none(),
        "a handler whose predicate never holds"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn pairs_keep_pointers_to_follow() {
    let ctx = setup();
    let script = "pair f[tid] = kprobe:vfs_read /args.count == 777/ with { file = args.file } -> kretprobe:vfs_read
    f:end { @name[str(f.file->f_path.dentry->d_name.name)] = count(); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(
        run.entries("@name"),
        [json!({"key": ["zero"], "count": 3})],
        "the kept file's name"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn pairs_count_restarts_and_unmatched_ends() {
    let ctx = setup();
    // Three reads start the first pair and only exit_group ends it, so there
    // are two restarts. The second pair is ended by the exit of every read,
    // but only reads of 777 bytes start it, so the loader's reads are
    // unmatched.
    let script = "pair once[tid] = tracepoint:syscalls:sys_enter_read /args.count == 777/ -> tracepoint:syscalls:sys_enter_exit_group
    once:end { @ended = count(); }
    pair each[tid] = tracepoint:syscalls:sys_enter_read /args.count == 777/ -> tracepoint:syscalls:sys_exit_read
    each:end { @matched = count(); }";
    let run = ctx.trace(script).command(dd(3)).run();
    run.assert_ok();
    assert_eq!(run.count("@ended"), 1, "the last start ended");
    let once = run.pair("once").expect("losses of the pair once");
    assert_eq!(once["restarted"], 2, "starts replaced before their end");
    assert_eq!(run.count("@matched"), 3, "matched reads");
    let each = run.pair("each").expect("losses of the pair each");
    assert!(
        each["unmatched"].as_u64().unwrap() >= 1,
        "reads with no start: {each}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn every_example_checks() {
    let ctx = setup();
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut failures = Vec::new();
    for entry in fs::read_dir(&examples).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "scry") {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        let output = ctx.on(["check", "--json", "-e", &source]).output().unwrap();
        if !output.status.success() {
            failures.push(format!(
                "{}:\n{}{}",
                path.file_name().unwrap().to_string_lossy(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
