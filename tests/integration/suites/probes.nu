# Each kind of probe, run on the VM: tracepoints with wildcards, kernel
# functions (kprobe, kretprobe, fentry, fexit), user functions, profiling,
# stacks and pairs. Also checks every example script against the VM.

use ../lib/scry.nu [trace entries on parse]
use ../lib/expect.nu
use ../lib/vm.nu

const EXAMPLES = path self ../../../examples

def dd [n: int]: nothing -> string {
    $"dd if=/dev/zero of=/dev/null bs=777 count=($n) status=none"
}

def ok [run: record] {
    expect ok $run "the run"
    expect equal $run.errors [] "errors"
}

# The keys of a map, as a list of lists.
def keys [run: record, map: string]: nothing -> list<any> {
    entries $run $map | get key
}

def count [run: record, map: string]: nothing -> int {
    entries $run $map | get count | math sum
}

# Every frame of every stack in a map's keys.
def frames [run: record, map: string]: nothing -> list<string> {
    entries $run $map | each { |e| $e.key.0.frames } | flatten
}

# A shell loop that keeps a CPU busy for a while, in the traced process
# itself: dash runs builtins without forking.
const BUSY = 'i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done'

export def tests []: nothing -> list<record> {
    [
        {name: "tracepoint wildcards and probe", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_open* { @[probe] = count(); }' -c "cat /etc/hostname"
            ok $run
            let probes = keys $run "@" | each { |k| $k.0 }
            expect that ("tracepoint:syscalls:sys_enter_openat" in $probes) $"openat is among: ($probes)"
            let started = $run.messages | where type == started | first
            expect that (($started.probes | length) > 1) $"the wildcard matched several probes: ($started.probes)"
        }}

        {name: "kprobe and kretprobe", run: { |ctx|
            let script = 'kprobe:vfs_read /args.count == 777/ { @calls = count(); @fd[args.file != 0] = count(); }
            kretprobe:vfs_read /retval == 777/ { @returns = count(); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (count $run "@calls") 3 "calls"
            expect equal (keys $run "@fd") [[1]] "a non-null file argument"
            expect equal (count $run "@returns") 3 "returns"
        }}

        {name: "fentry and fexit, with struct members", run: { |ctx|
            let script = 'fentry:vfs_read /args.count == 777/ { @name[str(args.file->f_path.dentry->d_name.name)] = count(); }
            fexit:vfs_read /args.count == 777/ { @ret[retval] = count(); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (entries $run "@name") [{key: [zero], count: 3}] "the file's name"
            expect equal (entries $run "@ret") [{key: [777], count: 3}] "retval"
        }}

        {name: "kprobe wildcards and func", run: { |ctx|
            let run = trace $ctx 'kprobe:vfs_rea* { @[func] = count(); }' -c (dd 2)
            ok $run
            let funcs = keys $run "@" | each { |k| $k.0 }
            expect that ("vfs_read" in $funcs) $"vfs_read is among: ($funcs)"
        }}

        {name: "kernel module functions", run: { |ctx|
            # Disk writes that skip the page cache reach the virtio_blk
            # module at once. Its requests may come from another process,
            # so the whole VM is traced while dd runs.
            let file = "/var/tmp/scry-module-test"
            let traced = { |script|
                let code = $"\(sleep 1; dd if=/dev/zero of=($file) bs=4k count=20 oflag=direct status=none; sync; rm -f ($file); sync\) & sudo ($ctx.vm_bin) run --json --duration 3s -e (vm quote $script); wait"
                vm sh $ctx.vm $code | parse
            }
            let functions = "/sys/kernel/tracing/available_filter_functions"
            let is_module = (vm sh $ctx.vm $"sudo grep -q 'virtio_queue_rq.*\\[virtio_blk\\]' ($functions)").exit_code == 0
            if not $is_module {
                # Ubuntu builds virtio_blk into the kernel. tcp_diag is a
                # module there, with BTF, and `ss -t` calls it for IPv4
                # and IPv6.
                let has_btf = (vm sh $ctx.vm "test -e /sys/kernel/btf/tcp_diag").exit_code == 0
                if not $has_btf {
                    expect skip "neither virtio_blk nor tcp_diag is a module with BTF on this VM"
                }
                let run = trace $ctx 'kprobe:tcp_diag_dump { @[func, args.r->sdiag_family] = count(); }' -c "ss -t"
                ok $run
                expect equal (keys $run "@" | sort) [[tcp_diag_dump 2] [tcp_diag_dump 10]] "calls by address family"
                # Trampolines, loaded with the module's BTF, and a loop
                # whose bounds come from an argument, which is a
                # bpf_loop callback where the kernel has it.
                let script = 'fentry:tcp_diag_dump { @[args.r->sdiag_family] = count(); for $i in 0..args.r->sdiag_family { @passes = count(); } }
                    fexit:tcp_diag_dump { @exits = count(); }'
                let run = trace $ctx $script -c "ss -t"
                ok $run
                expect equal (keys $run "@" | sort) [[2] [10]] "fentry: calls by address family"
                # A pass per call for each of its family's number.
                let calls = entries $run "@"
                let passes = $calls | each { |e| $e.key.0 * $e.count } | math sum
                expect equal (count $run "@passes") $passes "passes of the loop"
                expect equal (count $run "@exits") ($calls | get count | math sum) "fexit: returns"
                return
            }
            let has_btf = (vm sh $ctx.vm "test -e /sys/kernel/btf/virtio_blk").exit_code == 0
            if not $has_btf {
                # Without the module's BTF it is still traced by name, but
                # its arguments' types are unknown.
                let run = do $traced 'kprobe:virtio_queue_rq { @ = count(); }'
                ok $run
                expect that ((count $run "@") > 0) "calls were counted"
                let check = on $ctx check --json -e 'kprobe:virtio_queue_rq { @[args.hctx] = count(); }'
                expect contains $check.stdout "module `virtio_blk` has no BTF on this host"
                return
            }
            # The driver's own struct, through a cast, with its module's
            # types. Recent kernels send batches through virtio_queue_rqs,
            # and a flush through virtio_queue_rq.
            let run = do $traced 'kprobe:virtio_queue_rq* { @[func] = count(); }
                kprobe:virtio_queue_rq { @vqs[((struct virtio_blk *)args.hctx->queue->queuedata)->num_vqs] = count(); }'
            ok $run
            let funcs = keys $run "@" | each { |k| $k.0 }
            expect that ("virtio_queue_rq" in $funcs) $"virtio_queue_rq is among: ($funcs)"
            let cpus = (vm sh $ctx.vm nproc).stdout | str trim | into int
            let vqs = keys $run "@vqs" | each { |k| $k.0 }
            expect that ($vqs | all { |n| $n >= 1 and $n <= $cpus }) $"a queue count from 1 to ($cpus): ($vqs)"
            let run = do $traced 'fentry:virtio_queue_rq { @ = count(); }'
            ok $run
            expect that ((count $run "@") > 0) "fentry: calls were counted"
        }}

        {name: "array and pointer indexes", run: { |ctx|
            # dd reads 777 bytes from fd 0 and writes them to fd 1, 3 times:
            # read(fd, buf, count) has count in args[2]. A syscall with
            # fewer arguments has a stale register there, so the syscall's
            # number is checked too.
            let read = if $ctx.vm.arch == "aarch64" { 63 } else { 0 }
            # The dentry's inline name became a union in 6.14.
            let has_iname = (on $ctx check --json -e 'kprobe:vfs_read { @[args.file->f_path.dentry->d_iname[0]] = count(); }').exit_code == 0
            let inline = if $has_iname { "d_iname" } else { "d_shortname.string" }
            let script = $"tracepoint:raw_syscalls:sys_enter /args.args[2] == 777 && \(args.id == ($read) || args.id == ($read + 1)\)/ { @fd[args.args[0]] = count\(\); }
                kprobe:vfs_read /args.count == 777/ { @name[args.file->f_path.dentry->($inline)[0], args.file->f_path.dentry->d_name.name[1]] = count\(\); }"
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (entries $run "@fd" | each { |e| [$e.key.0 $e.count] }) [[0 3] [1 3]] "reads from fd 0 and writes to fd 1"
            # /dev/zero: 'z' from the dentry's inline name, 'e' through its
            # name pointer.
            expect equal (keys $run "@name") [[122 101]] "the file's name, by index"
        }}

        {name: "bitfields in kernel structs", run: { |ctx|
            # A TCP socket with SO_RCVBUF set connects to a closed port.
            # sk_kern_sock is a 1-bit field, 0 for a user's socket.
            # sk_userlocks is 4 bits on 5.10 (a whole byte later), where
            # SO_RCVBUF sets SOCK_RCVBUF_LOCK, 2. Newer kernels add
            # SOCK_CONNECT_BIND, 16, so only the low 4 bits are compared.
            let python = "import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
try:
    s.connect(('127.0.0.1', 1))
except OSError:
    pass"
            let run = trace $ctx 'kprobe:tcp_connect { @[args.sk->sk_userlocks & 15, args.sk->sk_kern_sock, args.sk->sk_no_check_tx] = count(); }' -c $"exec python3 -c (vm quote $python)"
            ok $run
            expect equal (keys $run "@") [[2, 0, 0]] "the socket's lock bits"
        }}

        {name: "kernel struct casts", run: { |ctx|
            let run = trace $ctx 'kprobe:vfs_read /args.count == 777/ { @[((struct file *)args.file)->f_flags & 3] = count(); }' -c (dd 1)
            ok $run
            # /dev/zero is opened read-only: O_RDONLY is 0.
            expect equal (keys $run "@") [[0]] "f_flags & O_ACCMODE"
        }}

        {name: "uprobe and uretprobe on libc", run: { |ctx|
            let script = 'uprobe:libc:malloc { @calls = count(); @size = max(args.arg0); }
            uretprobe:libc:malloc { @ok[retval != 0] = count(); }'
            let run = trace $ctx $script -c "ls /"
            ok $run
            expect that ((count $run "@calls") > 0) "malloc was called"
            expect that (((entries $run "@size") | first | get max) > 0) "malloc sizes"
            expect equal (keys $run "@ok") [[1]] "malloc returned memory"
        }}

        {name: "uprobes on libraries the dynamic linker's cache names", run: { |ctx|
            # A copy of libz in a directory only ld.so.conf.d names, which
            # the cache then gives for libz.so.1.
            let dir = "/opt/scry-test-lib"
            let libz = vm out $ctx.vm "readlink -f /lib/*-linux-gnu/libz.so.1" | str trim
            vm will-undo $ctx.vm $"rm -rf ($dir) /etc/ld.so.conf.d/0-scry-test.conf; ldconfig"
            vm out $ctx.vm $"sudo mkdir ($dir) && sudo cp ($libz) ($dir)/libz.so.1 && echo ($dir) | sudo tee /etc/ld.so.conf.d/0-scry-test.conf >/dev/null && sudo ldconfig" | ignore
            let cached = vm out $ctx.vm "ldconfig -p | grep 'libz.so.1 '"
            let plan = on $ctx check --json -e 'uprobe:libz:inflate { @ = count(); }'
            vm undo $ctx.vm
            expect contains $cached $dir "the cache"
            expect ok $plan
            let plan = $plan.stdout | lines | each { from json } | where type == check | first
            expect equal $plan.probes [$"uprobe:($dir)/libz.so.1:inflate"] "the probe"
        }}

        {name: "uprobes on files matching a wildcard", run: { |ctx|
            let run = trace $ctx 'uprobe:/usr/lib/*-linux-gnu/libc.so.?:malloc { @[probe] = count(); }' -c "ls /"
            ok $run
            let probes = keys $run "@" | each { |k| $k.0 }
            expect equal ($probes | length) 1 $"one libc: ($probes)"
            expect matches $probes.0 '^uprobe:/usr/lib/[a-z0-9_]+-linux-gnu/libc\.so\.6:malloc$' "the probe"
        }}

        {name: "profile", run: { |ctx|
            let run = trace $ctx 'profile:hz:199 { @[comm] = count(); @cpus[cpu < 4096] = count(); }' -c $BUSY
            ok $run
            expect that ((count $run "@") > 0) "samples of the busy shell"
            expect equal (keys $run "@cpus") [[1]] "cpu"
        }}

        {name: "kernel stacks", run: { |ctx|
            let run = trace $ctx 'kprobe:vfs_read /args.count == 777/ { @[kstack] = count(); }' -c (dd 2)
            ok $run
            let frames = frames $run "@"
            expect that ($frames | any { |f| $f =~ 'read' }) $"a frame names a read function: ($frames)"
            let lost = entries $run "@" | where { |e| $e.key.0.lost != null }
            expect equal $lost [] "lost stacks"
        }}

        {name: "user stacks", run: { |ctx|
            # Frames are named from the process's memory map, read once a
            # second, so the process has to live that long.
            let run = trace $ctx 'uprobe:libc:malloc { @[ustack] = count(); }' -c "sleep 1.5"
            ok $run
            let frames = frames $run "@"
            expect that ($frames | any { |f| $f =~ 'malloc' }) $"a frame names malloc: ($frames | first 10)"
        }}

        {name: "user stacks of short-lived processes, by build ID", run: { |ctx|
            # ls is gone long before its memory map would be read, so only
            # build IDs can name its frames.
            let script = 'uprobe:libc:malloc { @[ustack] = count(); }'
            let run = trace $ctx $script -c "ls /"
            ok $run
            let frames = frames $run "@"
            expect that ($frames | all { |f| $f !~ 'malloc\+' }) $"without build IDs, no names: ($frames | first 5)"
            let run = trace $ctx $script -c "ls /" --flags [--build-ids]
            ok $run
            let frames = frames $run "@"
            expect that ($frames | any { |f| $f =~ '^malloc\+0x0 \(/.*libc' }) $"a frame names malloc: ($frames | first 10)"
        }}

        {name: "user stacks from before an exec", run: { |ctx|
            # The shell opens /dev/null for 1.5s, long enough for its memory
            # map to be read, then becomes sleep, which outlives the run. Its
            # stacks must be named from the shell's map, not sleep's.
            let workload = 'for i in 1 2 3 4 5 6; do echo > /dev/null; sleep 0.25; done; exec sleep 10'
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_openat /comm == "sh"/ { @[ustack] = count(); }' -c $workload --flags [--duration "3s"]
            ok $run
            let frames = frames $run "@"
            expect that ($frames | any { |f| $f =~ '\+0x[0-9a-f]+ \(/.*libc' }) $"a frame names a libc function: ($frames | first 10)"
            expect that ($frames | all { |f| $f !~ '/sleep\)' }) $"no frame is named from sleep: ($frames | first 10)"
        }}

        {name: "user stacks of different programs at one path", run: { |ctx|
            # bash and python3, each bind-mounted at the same path in a mount
            # namespace of its own, as two containers might have them. Each
            # one's frames must be named from its own file.
            let dir = "/opt/scry-test-samepath"
            let app = $"($dir)/bin/app"
            vm will-undo $ctx.vm $"pkill -f ($dir); rm -rf ($dir)"
            vm out $ctx.vm $"sudo mkdir -p ($dir)/bin && sudo touch ($app) && sudo cp /usr/bin/bash ($dir)/bash && sudo cp \"$\(readlink -f /usr/bin/python3\)\" ($dir)/python" | ignore
            let start = { |program, code|
                let inner = $"mount --bind ($dir)/($program) ($app) && exec ($app) -c (vm quote $code)"
                vm out $ctx.vm $"sudo sh -c (vm quote $"unshare -m sh -c (vm quote $inner) >/dev/null 2>&1 & echo $!")" | str trim | into int
            }
            let bash = do $start "bash" 'end=$((SECONDS + 6)); while [ $SECONDS -lt $end ]; do x=$x.; [ ${#x} -gt 5000 ] && x=; done'
            let python = do $start "python" "import time\nend = time.time() + 6\nwhile time.time() < end: l = [str(i) for i in range(2000)]"
            let run = trace $ctx 'uprobe:libc:malloc /comm == "app"/ { @[pid, ustack] = count(); }' --flags [--duration "2s"]
            vm undo $ctx.vm
            ok $run
            let stacks = entries $run "@"
            let frames_of = { |pid| $stacks | where { |e| $e.key.0 == $pid } | each { |e| $e.key.1.frames } | flatten }
            # Without frame pointers, as in Ubuntu before 24.04, the walk
            # doesn't get past malloc into the programs' own code.
            let walked = [$bash $python] | all { |pid| do $frames_of $pid | any { |f| $f =~ 'bin/app\)$' } }
            if not $walked {
                expect skip "bash and python3 here aren't built with frame pointers"
            }
            let in_app = { |frames| $frames | where { |f| $f =~ '\+0x[0-9a-f]+ \(/opt/scry-test-samepath/bin/app\)' } }
            let bash_named = do $in_app (do $frames_of $bash)
            let python_named = do $in_app (do $frames_of $python)
            expect that ($bash_named | is-not-empty) $"bash frames are named: (do $frames_of $bash | first 10)"
            expect that ($bash_named | all { |f| $f !~ '^_?Py' }) $"bash frames aren't named from python: ($bash_named | first 10)"
            expect that ($python_named | any { |f| $f =~ '^_?Py' }) $"python frames are named from python: ($python_named | first 10)"
        }}

        {name: "pairs, with kept values", run: { |ctx|
            let script = 'pair r[tid] = kprobe:vfs_read with { n = args.count } -> kretprobe:vfs_read
            r:end /r.n == 777/ { @n[r.n] = count(); @ns = hist(r.ns); @slow = max(r.ns); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (entries $run "@n") [{key: [777], count: 3}] "matched pairs"
            expect equal ((entries $run "@ns") | first | get hist | get count | math sum) 3 "durations"
            expect that (((entries $run "@slow") | first | get max) > 0) "a duration over 0ns"
        }}

        {name: "pairs across tracepoints, and open()", run: { |ctx|
            # glibc's sleep calls clock_nanosleep.
            let script = 'pair s[tid] = tracepoint:syscalls:sys_enter_clock_nanosleep -> tracepoint:syscalls:sys_exit_clock_nanosleep
            s:end { @done = count(); }
            interval:ms:500 { print(open(s)); exit(); }'
            let run = trace $ctx $script -c "sleep 5"
            ok $run
            let open = entries $run "open(s)"
            expect equal ($open | length) 1 "open pairs"
            expect that ($open.0.age_ns > 100_000_000) $"the open pair's age: ($open.0.age_ns)ns"
            expect equal $run.finished.reason exit
        }}

        {name: "nested pairs", run: { |ctx|
            # The shell waits for each child in turn: wait4 doesn't nest, but
            # a nested pair must still match each start with its end.
            let script = 'pair nested w[tid] = tracepoint:syscalls:sys_enter_wait4 -> tracepoint:syscalls:sys_exit_wait4
            w:end { @n = count(); }
            tracepoint:syscalls:sys_exit_wait4 { @exits = count(); }'
            let run = trace $ctx $script -c "/bin/true; /bin/true; /bin/true"
            ok $run
            expect that ((count $run "@exits") >= 3) "a wait for each child"
            expect equal (count $run "@n") (count $run "@exits") "matched waits"
            expect equal ($run.pairs | get --optional w) null "pair losses"
        }}

        {name: "pair starts read from other probes", run: { |ctx|
            # vfs_read runs inside each of dd's reads, while the pairs are
            # open.
            let script = 'pair r[tid] = tracepoint:syscalls:sys_enter_read /args.count == 777/ with { fd = args.fd, who = comm } -> tracepoint:syscalls:sys_exit_read
            pair nested n[tid] = tracepoint:syscalls:sys_enter_read /args.count == 777/ with { bytes = args.count } -> tracepoint:syscalls:sys_exit_read
            r:end { @ended = count(); }
            kprobe:vfs_read /has_key(r[tid])/ {
                @inside[r[tid].who] = count();
                @fd = max(r[tid].fd + 10);
                @started = min(r[tid].ns > 0);
                @bytes = max(n[tid].bytes);
            }
            kprobe:vfs_read /!has_key(r[tid]) && comm == "dd"/ { @outside = count(); }'
            let run = trace $ctx $script -c "dd if=/dev/zero of=/dev/null bs=777 count=3 status=none"
            ok $run
            expect equal (count $run "@ended") 3 "the pair still ends"
            expect equal (entries $run "@inside") [{key: [dd], count: 3}] "the kept string"
            expect equal (entries $run "@fd" | get max) [10] "the kept fd"
            expect equal (entries $run "@started" | get min) [1] "time since the start"
            expect equal (entries $run "@bytes" | get max) [777] "a nested pair's latest start"
        }}

        {name: "usdt", run: { |ctx|
            # Ubuntu's libc declares USDT probes. mallopt() passes its
            # arguments to libc:memory_mallopt: a signed int and an int.
            let found = on $ctx probes 'usdt:libc:memory_mallopt'
            if $found.exit_code != 0 or not ($found.stdout | str contains "memory_mallopt") {
                expect skip "this VM's libc has no USDT probes"
            }
            let python = "import ctypes; ctypes.CDLL(None).mallopt(-1, 12345)"
            let script = 'usdt:libc:memory_mallopt { @[args.arg0, args.arg1] = count(); }
            usdt:libc:memory_mallopt_* { @any = count(); }'
            let run = trace $ctx $script -c $"exec python3 -c (vm quote $python)"
            ok $run
            expect equal (entries $run "@") [{key: [-1 12345], count: 1}] "mallopt's arguments"
            expect that ((count $run "@any") >= 1) "a probe matching a wildcard fired"

            # memory_mallopt_trim_threshold's second argument is
            # `8@mp_(%rip)`: a static variable, which only libc's debug
            # symbols name. Without them it is refused, saying so.
            let script = 'usdt:libc:memory_mallopt_trim_threshold { @[args.arg1] = count(); }'
            let run = trace $ctx $script -c $"exec python3 -c (vm quote $python)"
            if $run.exit_code == 0 {
                expect equal (entries $run "@") [{key: [12345], count: 1}] "mp_.trim_threshold"
            } else {
                expect contains ($run.errors | get 0.message) "debug symbols" "the error"
            }
        }}

        {name: "profile and interval spellings", run: { |ctx|
            let script = 'profile:ms:5 { @ms = count(); } profile:99hz { @hz = count(); }
            interval:s:1 { printf("s\n"); } interval:1s { printf("1s\n"); }'
            let run = trace $ctx $script -c $BUSY
            ok $run
            expect that ((count $run "@ms") > 0) "profile:ms:5 sampled the busy shell"
            expect that ((count $run "@hz") > 0) "profile:99hz sampled it"
        }}

        {name: "ntop of IPv4 and IPv6 addresses", run: { |ctx|
            # TCP connections to closed ports on 127.0.0.1 and ::1.
            let python = "import socket
for family, address in [(socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')]:
    try:
        socket.socket(family).connect((address, 1))
    except OSError:
        pass"
            let script = 'kprobe:tcp_connect /args.sk->__sk_common.skc_family == 2/ { @v4[ntop(args.sk->__sk_common.skc_daddr)] = count(); }
            kprobe:tcp_connect /args.sk->__sk_common.skc_family == 10/ { @v6[ntop(args.sk->__sk_common.skc_v6_daddr)] = count(); }'
            let run = trace $ctx $script -c $"exec python3 -c (vm quote $python)"
            ok $run
            expect equal (entries $run "@v4") [{key: [127.0.0.1], count: 1}] "an IPv4 address"
            expect equal (entries $run "@v6") [{key: ["::1"], count: 1}] "an IPv6 address from a 16-byte struct"
        }}

        {name: "pairs with a key on each side, and several handlers", run: { |ctx|
            # Each of dd's reads of 777 bytes ends at its write of them,
            # matched by the byte count on each side.
            let script = 'pair rw = tracepoint:syscalls:sys_enter_read[args.count] /args.count == 777/ with { fd = args.fd } -> tracepoint:syscalls:sys_enter_write[args.count]
            rw:end { @all = count(); }
            rw:end /rw.fd == 0 && args.fd == 1/ { @from_stdin = count(); }
            rw:end /rw.fd != 0/ { @never = count(); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (count $run "@all") 3 "every handler without a predicate"
            expect equal (count $run "@from_stdin") 3 "a handler with a predicate on both sides' values"
            expect equal ($run.maps | get --optional "@never") null "a handler whose predicate never holds"
        }}

        {name: "pairs keep pointers to follow", run: { |ctx|
            let script = 'pair f[tid] = kprobe:vfs_read /args.count == 777/ with { file = args.file } -> kretprobe:vfs_read
            f:end { @name[str(f.file->f_path.dentry->d_name.name)] = count(); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (entries $run "@name") [{key: [zero], count: 3}] "the kept file's name"
        }}

        {name: "pairs count restarts and unmatched ends", run: { |ctx|
            # Three reads start the pair and only exit_group ends it: two
            # restarts. Every read's exit ends the other pair, which only
            # 777-byte reads start, so the loader's reads are unmatched.
            let script = 'pair once[tid] = tracepoint:syscalls:sys_enter_read /args.count == 777/ -> tracepoint:syscalls:sys_enter_exit_group
            once:end { @ended = count(); }
            pair each[tid] = tracepoint:syscalls:sys_enter_read /args.count == 777/ -> tracepoint:syscalls:sys_exit_read
            each:end { @matched = count(); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (count $run "@ended") 1 "the last start ended"
            expect equal ($run.pairs.once.restarted) 2 "starts replaced before their end"
            expect equal (count $run "@matched") 3 "matched reads"
            expect that ($run.pairs.each.unmatched >= 1) $"reads with no start: ($run.pairs.each)"
        }}

        {name: "every example checks", run: { |ctx|
            let failures = ls ($EXAMPLES | path join "*.scry" | into glob) | get name | each { |file|
                let result = on $ctx check --json -e (open --raw $file)
                if $result.exit_code != 0 {
                    $"($file | path basename):\n($result.stdout)($result.stderr)"
                }
            } | compact
            if ($failures | is-not-empty) {
                expect fail ($failures | str join "\n")
            }
        }}
    ]
}
