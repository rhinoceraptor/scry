# The language, run on the VM. Workloads run with `-c`, so only they are
# traced and the counts are exact.

use ../lib/scry.nu [trace entries entry]
use ../lib/expect.nu

# Reads 777 bytes N times from /dev/zero: an unusual size, easy to pick out.
def dd [n: int]: nothing -> string {
    $"dd if=/dev/zero of=/dev/null bs=777 count=($n) status=none"
}

def ok [run: record] {
    expect ok $run "the run"
    expect equal $run.errors [] "errors"
}

# The value of a map without keys.
def value [run: record, map: string]: nothing -> record {
    let all = entries $run $map
    expect equal ($all | length) 1 $"the number of entries in ($map)"
    $all | first
}

export def tests []: nothing -> list<record> {
    [
        {name: "counts by key", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_openat { @[comm] = count(); }' -c "cat /etc/hostname"
            ok $run
            expect equal $run.finished.reason command_exited
            let keys = entries $run "@" | each { |e| $e.key.0 }
            expect that ("cat" in $keys) $"cat is among the keys: ($keys)"
            expect that ($keys | all { |k| $k in [sh cat] }) $"only the command is traced: ($keys)"
        }}

        {name: "predicates and printf", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { printf("read %d from fd %d\n", args.count, args.fd); }' -c (dd 3)
            ok $run
            expect equal $run.printed ["read 777 from fd 0\n" "read 777 from fd 0\n" "read 777 from fd 0\n"]
        }}

        {name: "aggregates", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @c = count(); @s = sum(args.count); @mn = min(args.fd); @mx = max(args.count);
                @a = avg(args.count); @st = stats(args.count); @k[comm] = sum(1);
            }'
            let run = trace $ctx $script -c (dd 4)
            ok $run
            expect equal (value $run "@c").count 4 "count()"
            expect equal (value $run "@s").sum 3108 "sum()"
            expect equal (value $run "@mn").min 0 "min()"
            expect equal (value $run "@mx").max 777 "max()"
            expect equal ((value $run "@a") | select avg count) {avg: 777, count: 4} "avg()"
            expect equal ((value $run "@st") | reject key) {count: 4, avg: 777, total: 3108} "stats()"
            expect equal (entries $run "@k") [{key: [dd], sum: 4}] "sum() by comm"
        }}

        {name: "histograms", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @h = hist(args.count); @l = lhist(args.count, 0, 1000, 100); @neg = lhist(0 - 5, -10, 10, 5);
            }'
            let run = trace $ctx $script -c (dd 2)
            ok $run
            expect equal (value $run "@h").hist [{min: 512, max: 1023, count: 2}] "hist()"
            expect equal (value $run "@l").lhist [{min: 700, max: 799, count: 2}] "lhist()"
            expect equal (value $run "@neg").lhist [{min: -5, max: -1, count: 2}] "lhist() of a negative value"
        }}

        {name: "map values, has_key and len", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @last = args.count; @n[comm] = @n[comm] + 1;
                if (has_key(@n["dd"])) { @seen = 1; }
                if (has_key(@n["nope"])) { @wrong = 1; }
            }
            END { printf("len %d\n", len(@n)); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (value $run "@last").value 777 "@last"
            expect equal (entries $run "@n") [{key: [dd], value: 3}] "@n"
            expect equal (value $run "@seen").value 1 "@seen"
            expect equal ($run.maps | get --optional "@wrong") null "@wrong"
            expect equal $run.printed ["len 1\n"]
        }}

        {name: "delete", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_openat { @open[tid] = nsecs; }
            tracepoint:syscalls:sys_exit_openat /has_key(@open[tid])/ { @done = count(); delete(@open[tid]); }'
            let run = trace $ctx $script -c "cat /etc/hostname"
            ok $run
            expect that ((value $run "@done").count >= 1) "@done counts the opens"
            expect equal ($run.maps | get --optional "@open" | default []) [] "@open after deleting"
        }}

        {name: "delete from keyless maps and histograms", run: { |ctx|
            # dd reads, then writes, three times; each write deletes what
            # the reads added, on every CPU.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @n = count(); @h[1] = hist(args.count); @l = lhist(args.count, 0, 1000, 100); @v = 5; @kept = count();
            }
            tracepoint:syscalls:sys_enter_write /args.count == 777/ { delete(@n); delete(@h[1]); delete(@l); delete(@v); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            for map in ["@n" "@h" "@l" "@v"] {
                expect equal ($run.maps | get --optional $map | default []) [] $"($map) after deleting"
            }
            expect equal (value $run "@kept").count 3 "@kept"
        }}

        {name: "print and clear from probes", run: { |ctx|
            # Each read prints @n; each write clears @k. Userspace does
            # them as it reads the ring buffer, so a print may show a later
            # count than when it was sent.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { @n = count(); @k[1] = count(); print(@n); }
            tracepoint:syscalls:sys_enter_write /args.count == 777/ { clear(@k); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            let prints = $run.messages | where { |m| $m.type == map and $m.name == "@n" }
            # Three from the probe, then the results at the end.
            expect equal ($prints | length) 4 "prints of @n"
            expect that ($prints | all { |m| ($m.entries | get count | math sum) >= 1 }) "every print shows a count"
            expect equal (value $run "@n").count 3 "@n at the end"
            expect equal ($run.maps | get --optional "@k" | default []) [] "@k after clearing"
        }}

        {name: "zero and trunc", run: { |ctx|
            # dd's syscalls, counted three times over: @all is left alone,
            # END keeps @top's 2 largest and zeroes @zero, and dd's exit
            # has a probe zero @exit.
            let script = 'tracepoint:raw_syscalls:sys_enter { @all[args.id] = count(); @top[args.id] = count(); @zero[args.id] = count(); @exit[args.id] = count(); }
            tracepoint:syscalls:sys_enter_exit_group { zero(@exit); }
            END { trunc(@top, 2); zero(@zero); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            let all = entries $run "@all"
            expect that (($all | length) > 2) "dd makes more than 2 kinds of syscall"
            let largest = $all | get count | sort --reverse | first 2
            expect equal (entries $run "@top" | get count | sort --reverse) $largest "the 2 largest"
            for map in ["@zero" "@exit"] {
                let zeroed = entries $run $map
                expect equal ($zeroed | get key | sort) ($all | get key | sort) $"($map) keeps every key"
                expect that ($zeroed | all { |e| $e.count == 0 }) $"($map) is all zeros"
            }
        }}

        {name: "normalize", run: { |ctx|
            # Three reads of 777 bytes: 2331 in all, so 23 hundreds. dd's
            # exit has a probe normalize @avg, whose average is 777.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { @bytes = sum(args.count); @avg[1] = avg(args.count); @raw = sum(args.count); }
            tracepoint:syscalls:sys_enter_exit_group { normalize(@avg, 10); }
            END { normalize(@bytes, 100); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            let map = { |name| $run.messages | where { |m| $m.type == map and $m.name == $name } | last }
            expect equal ((do $map "@bytes").entries.0.sum) 23 "@bytes in hundreds"
            expect equal ((do $map "@bytes").divided_by) 100 "@bytes says what it was divided by"
            expect equal ((do $map "@avg").entries.0.avg) 77 "@avg in tens"
            expect equal ((do $map "@raw").entries.0.sum) 2331 "@raw, left alone"
            expect equal ((do $map "@raw") | get --optional divided_by) null "@raw has no divisor"
        }}

        {name: "printa", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { @r[comm, args.fd] = count(); }
            tracepoint:syscalls:sys_enter_exit_group { printa("from a probe: %@d %s %d\n", @r); }
            END { printa("%-4s fd %d: %@d\n", @r); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal ($run.printed | str join "") "from a probe: 3 dd 0\ndd   fd 0: 3\n" "each entry through the format"
        }}

        {name: "log-linear histograms", run: { |ctx|
            # dd's three reads of 777 bytes land in [700, 800), and -777 below
            # the first power. @wide has 962 buckets, the most the verifier
            # gets here.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @ll = llhist(args.count, 10, 0, 3, 10);
                @neg = llhist(0 - args.count, 10, 0, 3, 10);
                @wide[comm] = llhist(args.count, 2, 6, 35, 64);
            }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            let map = { |name| $run.messages | where { |m| $m.type == map and $m.name == $name } | last }
            expect equal ((do $map "@ll").entries.0.llhist) [{min: 700, max: 799, count: 3}] "777 in [700, 800)"
            expect equal ((do $map "@neg").entries.0.llhist) [{min: null, max: 0, count: 3}] "-777 below 1"
            expect equal ((do $map "@wide").entries.0.llhist) [{min: 768, max: 783, count: 3}] "777 in [768, 784), buckets 16 wide from 512"
        }}

        {name: "reading maps in END", run: { |ctx|
            # Aggregates add up every CPU's part, a key can read a map, and
            # each statement sees the map as it is then.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @n[comm] = count(); @s[args.fd] = sum(args.count); @a = avg(args.count);
                @v[1] = 0; @v[2] = args.fd + 5;
            }
            END {
                $k = 2;
                printf("%d %d %d %d %d %d %d\n", @n["dd"], @n["nope"], @s[@v[1]], @a, @v[$k], has_key(@v[2]), has_key(@v[3]));
                clear(@n);
                printf("%d\n", @n["dd"]);
            }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal ($run.printed | str join "") "3 0 2331 777 5 1 0\n0\n" "values read in END"
        }}

        {name: "a map read inside a read's key", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @fd[tid] = args.fd + 10;
                @by[10] = args.count;
                @got = @by[@fd[tid]];
                @has = has_key(@by[@fd[tid] + @fd[tid] - 10]);
            }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (value $run "@got").value 777 "@by[@fd[tid]]"
            expect equal (value $run "@has").value 1 "has_key() with reads in its key"
        }}

        {name: "strings in maps", run: { |ctx|
            # comm and a user string kept in maps and thread variables, read
            # back in probes, as keys and in END.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { @who[args.fd] = comm; self->who = comm; @last = comm; @gone[tid] = comm; }
            tracepoint:syscalls:sys_exit_read /self->who == "dd"/ { @back[self->who] = count(); delete(self->who); }
            tracepoint:syscalls:sys_enter_openat /comm == "dd"/ { self->path = str(args.filename); }
            tracepoint:syscalls:sys_exit_openat /comm == "dd"/ { @opened[self->path] = count(); delete(self->path); }
            END { printf("%s %s %d\n", @who[0], @last, has_key(@who[1])); clear(@gone); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            # Empty once cleared, so not printed.
            expect equal ($run.messages | where { |m| $m.type == map and $m.name == "@gone" }) [] "a map of strings, cleared"
            expect equal ($run.printed | str join "") "dd dd 0\n" "strings read in END"
            expect equal (value $run "@back") {key: [dd], count: 3} "a string read back as a key"
            expect equal (value $run "@who") {key: [0], value: dd} "a map of strings"
            expect equal (value $run "@last") {key: [], value: dd} "a keyless map of strings"
            let zero = entries $run "@opened" | where { |e| $e.key == ["/dev/zero"] }
            expect equal ($zero | get count) [1] "a user string kept in a thread variable"
        }}

        {name: "probe groups and filters", run: { |ctx|
            # Kernel functions and a syscall exit, rather than syscall
            # entries, which some 7.0 kernels run on one CPU only.
            let script = 'probeset io = kprobe:vfs_read, kprobe:vfs_write
            probeset io_returns = kretprobe:vfs_read, kretprobe:vfs_write
            filter sized = args.count == 777
            filter from_dd = comm == "dd"
            io /sized && from_dd/ { @calls[func] = count(); }

            probeset mixed = io, tracepoint:syscalls:sys_exit_read
            mixed /from_dd/ { @kinds[probe] = count(); }

            pair op[tid, func] = io /sized/ -> io_returns
            filter whole = retval == 777
            op:end /whole/ { @ops[func] = count(); }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            let by_func = [{key: [vfs_read], count: 3} {key: [vfs_write], count: 3}]
            expect equal (entries $run "@calls" | sort-by key) $by_func "a group with filters"
            expect equal (entries $run "@ops" | sort-by key) $by_func "a pair of groups, filtered at the start and in the handler"
            let kinds = entries $run "@kinds" | each { |e| $e.key.0 } | sort
            expect equal $kinds [kprobe:vfs_read kprobe:vfs_write tracepoint:syscalls:sys_exit_read] "a group mixing kinds of probes"
        }}

        {name: "thread variables", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { self->start = nsecs; }
            tracepoint:syscalls:sys_exit_read /self->start != 0/ { @took = hist(nsecs - self->start); @n = count(); self->start = 0; }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (value $run "@n").count 3 "matched reads"
            expect equal ((value $run "@took").hist | get count | math sum) 3 "histogram total"
        }}

        {name: "if, else and ?:", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                if (args.fd == 0) { @a = count(); } else { @b = count(); }
                @t[args.fd == 0 ? "stdin" : "other"] = count();
            }'
            let run = trace $ctx $script -c (dd 2)
            ok $run
            expect equal (value $run "@a").count 2 "the if side"
            expect equal ($run.maps | get --optional "@b") null "the else side"
            expect equal (entries $run "@t") [{key: [stdin], count: 2}] "?:"
        }}

        {name: "scratch variables", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { $x = args.count * 2; $x += 1; @v = max($x); }'
            let run = trace $ctx $script -c (dd 1)
            ok $run
            expect equal (value $run "@v").max 1555
        }}

        {name: "integers and casts", run: { |ctx|
            let script = 'BEGIN { printf("%d %d %d %d %d\n", -7 / 2, -7 % 2, (u8)300, (s8)200, 1 << 40); }
            tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                printf("%d %d %d %d\n", (0 - args.count) / 2, (0 - args.count) % 10, (u8)args.count, (s8)args.count);
            }'
            let run = trace $ctx $script -c (dd 1)
            ok $run
            expect equal $run.printed ["-3 -1 44 -56 1099511627776\n" "-388 -7 9 9\n"]
        }}

        {name: "strings", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_openat {
                $p = str(args.filename);
                if (strncmp($p, "/etc/host", 9) == 0) { @f[$p] = count(); }
                if ($p == "/etc/hostname") { @eq = count(); }
            }'
            let run = trace $ctx $script -c "cat /etc/hostname"
            ok $run
            expect equal (entries $run "@f") [{key: [/etc/hostname], count: 1}] "strncmp()"
            expect equal (value $run "@eq").count 1 "=="
        }}

        {name: "__data_loc strings", run: { |ctx|
            let run = trace $ctx 'tracepoint:sched:sched_process_exec { @[args.filename] = count(); }' -c "/bin/true"
            ok $run
            let names = entries $run "@" | each { |e| $e.key.0 }
            expect that ("/bin/true" in $names) $"/bin/true is among: ($names)"
        }}

        {name: "join()", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_execve { printf("%s\n", join(args.argv)); }' -c "/bin/echo one two three"
            ok $run
            expect that ("/bin/echo one two three\n" in $run.printed) $"printed: ($run.printed)"
        }}

        {name: "identity builtins", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_openat {
                @ids[pid == tid, uid, gid, username] = count();
                @misc[cgroup != 0, curtask != 0, nsecs > elapsed, cpu < 4096, ppid != 0] = count();
                @p[pid] = count();
            }'
            let run = trace $ctx $script -c "cat /etc/hostname"
            ok $run
            expect equal (entries $run "@ids" | get key) [[1 0 0 root]] "pid, uid, gid, username"
            expect equal (entries $run "@misc" | get key) [[1 1 1 1 1]] "cgroup, curtask, nsecs, elapsed, cpu, ppid"
            let started = $run.messages | where type == started | first
            expect equal (entries $run "@p" | get key) [[$started.only_pid]] "pid is the command's"
        }}

        {name: "script arguments", run: { |ctx|
            let run = trace $ctx 'BEGIN { printf("%d %s %d\n", $1, str($2), $#); }' --params ["42" "hello there"]
            ok $run
            expect equal $run.printed ["42 hello there 2\n"]
        }}

        {name: "BEGIN, END and interval", run: { |ctx|
            let script = 'BEGIN { printf("begin\n"); } interval:ms:200 { printf("tick\n"); } END { printf("end\n"); }'
            let run = trace $ctx $script --flags [--duration "1100ms"]
            ok $run
            expect equal ($run.printed | first) "begin\n"
            expect equal ($run.printed | last) "end\n"
            let ticks = $run.printed | where { |p| $p == "tick\n" } | length
            expect that ($ticks >= 4 and $ticks <= 6) $"about 5 ticks in 1.1s, not ($ticks)"
            expect equal $run.finished.reason time_limit
        }}

        {name: "exit() from a probe", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { printf("once\n"); exit(); }' -c (dd 5)
            ok $run
            expect equal $run.printed ["once\n"]
            expect equal $run.finished.reason exit
        }}

        {name: "print() of the top N, and clear()", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read { @r[args.count] = count(); }
            END { print(@r, 1); clear(@r); }'
            let run = trace $ctx $script -c (dd 5)
            ok $run
            expect equal (entries $run "@r") [{key: [777], count: 5}] "the top entry"
        }}

        {name: "for loops", run: { |ctx|
            # In a kernel probe, a loop over read()'s and write()'s
            # arguments: fd 0 or 1, the buffer's address, then 777. Other
            # syscalls can have a stale 777 in args[2], so the number is
            # checked too.
            let read = if $ctx.vm.arch == "aarch64" { 63 } else { 0 }
            let script = $"tracepoint:raw_syscalls:sys_enter /args.args[2] == 777 && \(args.id == ($read) || args.id == ($read + 1)\)/ {
                for $i in 0..3 { @arg[$i, args.args[$i] == 777 || args.args[$i] == 0] = count\(\); }
            }
            BEGIN { for $i in 1..4 { for $j in 0..$i { printf\(\"%d%d\\n\", $i, $j\); } } }"
            let run = trace $ctx $script -c (dd 2)
            ok $run
            expect equal ($run.printed | str join "" | lines) ["10" "20" "21" "30" "31" "32"] "nested passes in BEGIN"
            # dd's writes to fd 1 match too, but never with 0 or 777 for
            # the buffer.
            let args = entries $run "@arg" | each { |e| $e.key } | sort
            expect equal $args [[0 0] [0 1] [1 0] [2 1]] "each argument's pass"
        }}

        {name: "buf() and %r", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_openat /str(args.filename) == "/etc/hostname"/ {
                printf("%r|%r\n", buf(args.filename, 9), buf(args.filename, 14)); @[buf(args.filename, 4)] = count();
            }'
            let run = trace $ctx $script -c "cat /etc/hostname"
            ok $run
            expect equal $run.printed [('/etc/host|/etc/hostname\x00' + "\n")]
            expect equal (entries $run "@" | get key) [[{hex: "2f657463"}]] "a buffer key in JSON"
        }}

        {name: "formatted values", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @ip[ntop(0x0100007f)] = count(); @who[username] = count();
                printf("%s|%s\n", strftime("%Y-%m-%d", nsecs), ntop(0x0101a8c0));
            }'
            let run = trace $ctx $script -c (dd 1)
            ok $run
            expect equal (entries $run "@ip" | get key) [[127.0.0.1]] "ntop() as a key"
            expect equal (entries $run "@who" | get key) [[root]] "username as a key"
            expect matches ($run.printed | first) '^\d{4}-\d\d-\d\d\|192\.168\.1\.1\n$' "strftime() and ntop() in printf"
        }}

        {name: "tuples", run: { |ctx|
            # A variable widened by a later assignment, a tuple that reads
            # its own variable, a map of tuples whose string widens, a
            # thread variable holding one, and reads of them in END,
            # including a key that isn't there.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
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
            }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            let line = "(1, dd) 1 dd|    (7, x)|\n"
            expect equal $run.printed [$line $line $line "(a longer string, -2) -2 a longer string (0, )\n" "(a longer string, -2)\n" "1 dd\n"]
            expect equal (entries $run "@last" | get value) [[1 dd]] "a map of tuples, as JSON arrays"
            expect equal (value $run "@pair").value ["a longer string" -2] "a keyless map of tuples"
            expect equal (value $run "@back") {key: [kept], count: 3} "a tuple in a thread variable"
        }}

        {name: "loops with bounds known at run time, and break", run: { |ctx|
            # 777 / 100 = 7 passes, cut to 5 by `break`; 777 passes, cut at
            # the most allowed, 100, and counted, or all of them through
            # `bpf_loop`; and comm's length found by a loop with a `break`.
            # In END, a loop over a value read from a map, and one that
            # runs 3000 passes, which userspace allows.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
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
            }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (value $run "@passes").count 15 "passes up to the break"
            let long = if $ctx.vm.bpf_loop { 777 } else { 100 }
            expect equal (value $run "@long").count (3 * $long) "passes up to the most allowed"
            expect equal (value $run "@len") {key: [2], count: 3} "comm's length"
            expect equal $run.printed ["0\n" "1\n" "2\n"] "a loop in END"
            let cut = if $ctx.vm.bpf_loop { 0 } else { 3 }
            expect equal $run.finished.cut_loops $cut "loops stopped at the most passes"
        }}

        {name: "long loops, through bpf_loop", run: { |ctx|
            if not $ctx.vm.bpf_loop {
                expect skip $"($ctx.vm.kernel | str join '.') has no bpf_loop"
            }
            # A constant loop too long to unroll; one over read()'s count,
            # with an unrolled loop, a break and a variable read in it.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                for $i in 0..1000 { @constant = count(); }
                for $j in 0..args.count {
                    @long = count();
                    for $k in 0..3 { @inner[$k] = sum($j); }
                    if ($j == 100) { break; }
                }
            }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (value $run "@constant").count 3000 "a constant loop of 1000 passes"
            expect equal (value $run "@long").count 303 "passes up to a break"
            let sum = 3 * (100 * 101 / 2)
            expect equal (entries $run "@inner" | get sum) [$sum $sum $sum] "an unrolled loop in one"
            expect equal $run.finished.cut_loops 0 "no loop stopped at the most passes"

            # Cut at 10000 passes for a read of 77777 bytes.
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 77777/ {
                for $j in 0..args.count { @long = count(); }
            }'
            let run = trace $ctx $script -c "dd if=/dev/zero of=/dev/null bs=77777 count=2 status=none"
            ok $run
            expect equal (value $run "@long").count 20000 "passes up to the most"
            expect equal $run.finished.cut_loops 2 "loops stopped at the most passes"

            # exit() from a loop.

            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                for $i in 0..args.count { if ($i == 500) { printf("%d\n", $i); exit(); } }
                @after = count();
            }'
            let run = trace $ctx $script -c (dd 3)
            expect equal $run.finished.reason "exit" "exit() in the loop"
            expect equal $run.printed ["500\n"] "printed before exit()"
            expect equal ($run.maps | get --optional "@after" | default []) [] "nothing after exit()"
        }}

        {name: "indexes known at run time", run: { |ctx|
            # read(0, buf, 777): fd + 2 indexes the count. Past an array's
            # end reads 0.
            let read = if $ctx.vm.arch == "aarch64" { 63 } else { 0 }
            let script = $"tracepoint:raw_syscalls:sys_enter /args.id == ($read) && args.args[2] == 777/ {
                $i = args.args[0] + 2;
                @count = max\(args.args[$i]\);
                @past[args.args[$i + 10]] = count\(\);
                @comm[curtask->comm[args.args[0]], curtask->comm[args.args[0] + 100]] = count\(\);
            }"
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (value $run "@count").max 777 "args.args[fd + 2]"
            expect equal (value $run "@past") {key: [0], count: 3} "an index past the end"
            # 'd' from comm[0], and 0 past its end.
            expect equal (value $run "@comm") {key: [100 0], count: 3} "curtask->comm[i]"
        }}

        {name: "tracepoint char arrays", run: { |ctx|
            # sleep blocks, so it switches out with its name in prev_comm.
            let script = 'tracepoint:sched:sched_switch /args.prev_pid == pid/ {
                $i = (args.prev_pid & 0) + 1;
                @c[args.prev_comm, args.prev_comm[0], args.prev_comm[$i], args.prev_comm[$i + 100]] = count();
            }'
            let run = trace $ctx $script -c "sleep 0.2"
            ok $run
            # "sleep": 's' and 'l', and 0 past the end. The process can also
            # switch out before it execs, under its earlier name.
            let keys = entries $run "@c" | get key | where { |k| $k.0 == sleep }
            expect equal $keys [[sleep 115 108 0]] "a char[16] field and its bytes"
        }}

        {name: "delete above the first assignment", run: { |ctx|
            # dd reads, then writes: each write deletes what its read kept.
            let script = 'tracepoint:syscalls:sys_enter_write /args.count == 777/ { delete(@pending[tid]); @deleted = count(); }
            tracepoint:syscalls:sys_enter_read /args.count == 777/ { @pending[tid] = args.count; }'
            let run = trace $ctx $script -c (dd 3)
            ok $run
            expect equal (value $run "@deleted").count 3 "deletes"
            expect equal ($run.maps | get --optional "@pending" | default []) [] "@pending after deleting"
        }}

        {name: "comments, else if and compound assignments", run: { |ctx|
            let script = "#!/usr/bin/env scry
// A comment on its own line.
/* A block comment,
   over two lines. */
tracepoint:syscalls:sys_enter_read /args.count == 777/ { // to the end of the line
    $x = 100; $x -= 1; $x *= 3; $x /= 2; $x %= 100;
    @x = max($x);
    if (args.fd == 5) { @which = max(1); } else if (args.fd == 0) { @which = max(2); } else { @which = max(3); }
}"
            let run = trace $ctx $script -c (dd 1)
            ok $run
            # (100 - 1) * 3 / 2 % 100
            expect equal (value $run "@x").max 48 "-=, *=, /= and %="
            expect equal (value $run "@which").max 2 "else if"
        }}

        {name: "operators", run: { |ctx|
            # The same operations in a kernel probe and in BEGIN, which
            # scry evaluates itself: 777 is 0x309.
            let ops = '~N, !N, !0, (0 - N) >> 4, N >> 4, N & 0xf, N | 0x1000, N ^ 0x309, N << 2, 0 - N < 1, 0xffffffffffffffff > N, N > 700 && N < 1000, N < 700 || N > 1000, N != 777'
            let format = '"%d %d %d %d %d %d %d %d %d %d %d %d %d %d\n"'
            let script = $"tracepoint:syscalls:sys_enter_read /args.count == 777/ { printf\(($format), ($ops | str replace --all N 'args.count')\); }
            BEGIN { printf\(($format), ($ops | str replace --all N '(u64)777')\); }"
            let run = trace $ctx $script -c (dd 1)
            ok $run
            let line = "-778 0 1 -49 48 9 4873 0 3108 1 1 1 0 0\n"
            expect equal $run.printed [$line $line] "in BEGIN, then in the kernel"
        }}

        {name: "printf conversions and flags", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                printf("[%x] [%X] [%#x] [%o] [%#o] [%u] [%i] [%+d] [% d]\n", args.count, args.count, args.count, 8, 8, 0 - 1, 42, 5, 5);
                printf("[%5d] [%-5d|] [%05d] [%c] [%.3s] [%-6s|] [%6s] [%p] [%%]\n", 42, 42, 42, 65, "abcdef", comm, comm, 4096);
            }'
            let run = trace $ctx $script -c (dd 1)
            ok $run
            expect equal $run.printed [
                "[309] [309] [0x309] [10] [010] [18446744073709551615] [42] [+5] [ 5]\n"
                "[   42] [42   |] [00042] [A] [abc] [dd    |] [    dd] [0x1000] [%]\n"
            ]
        }}

        {name: "str() with a length, and buf() of arrays", run: { |ctx|
            let read = if $ctx.vm.arch == "aarch64" { 63 } else { 0 }
            let script = $"tracepoint:syscalls:sys_enter_openat /str\(args.filename\) == \"/etc/hostname\"/ {
                @short[str\(args.filename, 5\)] = count\(\);
                @comm[buf\(curtask->comm, 4\)] = count\(\);
            }
            tracepoint:raw_syscalls:sys_enter /args.id == ($read) && args.args[2] == 777/ { @args[buf\(args.args\)] = count\(\); }"
            let run = trace $ctx $script -c "cat /etc/hostname"
            ok $run
            expect equal (value $run "@short").key ["/etc"] "the first 4 bytes and a NUL"
            expect equal (value $run "@comm").key [{hex: "63617400"}] "a kernel array's first bytes: cat"
            let run = trace $ctx $script -c (dd 1)
            ok $run
            # Six 8-byte arguments: the count is the third.
            let hex = (value $run "@args").key.0.hex
            expect equal ($hex | str length) 96 "the whole array"
            expect equal ($hex | str substring 32..47) "0903000000000000" "the count, 777, little-endian"
        }}

        {name: "several probes in a block, and userspace builtins", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_read, tracepoint:syscalls:sys_enter_write /args.count == 777/ { @[probe] = count(); }
            BEGIN { printf("%s %d %d\n", probe, nsecs > 0, elapsed < 1000000000); }
            interval:200ms { printf("%s %d\n", probe, elapsed >= 200000000); exit(); }
            END { printf("%s\n", probe); }'
            let run = trace $ctx $script -c "sleep 5"
            ok $run
            expect equal $run.printed ["BEGIN 1 1\n" "interval:200ms 1\n" "END\n"]
            expect equal $run.finished.reason exit
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_read, tracepoint:syscalls:sys_enter_write /args.count == 777/ { @[probe] = count(); }' -c (dd 2)
            ok $run
            expect equal (entries $run "@" | sort-by key) [{key: [tracepoint:syscalls:sys_enter_read], count: 2} {key: [tracepoint:syscalls:sys_enter_write], count: 2}] "a block on two probes"
        }}
    ]
}
