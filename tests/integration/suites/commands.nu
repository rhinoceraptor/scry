# The commands and limits, run on the VM: check, --approved, probes,
# doctor, errors, every way a run stops, self-exclusion and escaping.

use ../lib/scry.nu [trace on parse entries]
use ../lib/vm.nu
use ../lib/expect.nu

const QUIET = 'tracepoint:sched:sched_process_exit /pid == 1/ { @ = count(); }'

def --wrapped check-json [ctx: record, ...args: string]: nothing -> record {
    let result = on $ctx check --json ...$args
    expect ok $result "check"
    $result.stdout | lines | each { from json } | where type == check | first
}

# The codes of the warnings `check` gives.
def --wrapped warning-codes [ctx: record, ...args: string]: nothing -> list<string> {
    on $ctx check --json ...$args | get stdout | lines | each { from json } | where type == warning | get code
}

# `scry run --json` on the VM in a PID namespace of its own, as in a
# container.
def --wrapped in-namespace [ctx: record, ...args: string]: nothing -> record {
    vm cmd $ctx.vm sudo unshare --pid --fork --mount-proc $ctx.vm_bin run --json ...$args | parse
}

# A failed run's error, with its code.
def refused [run: record]: nothing -> record {
    expect failed $run "the run"
    expect equal ($run.errors | length) 1 "the number of errors"
    $run.errors | first
}

export def tests []: nothing -> list<record> {
    [
        {name: "results come before detaching many probes", run: { |ctx|
            # Detaching takes the kernel about 50ms a probe, so with 20 or
            # more the programs are told to stop, and the results come
            # first.
            let names = [read write openat close lseek mmap munmap brk ioctl pread64 pwrite64 readv writev dup dup3 getpid getppid getuid geteuid getgid getegid gettid]
            let probes = $names | each { |n| $"tracepoint:syscalls:sys_enter_($n)" } | str join ", "
            let run = trace $ctx $"($probes) { @n[probe] = count\(\); }" -c "dd if=/dev/zero of=/dev/null bs=1 count=10 status=none"
            expect ok $run
            let kinds = $run.messages | get type | where { |t| $t in [map detaching finished] }
            expect equal $kinds [map detaching finished] "the order of the messages"
            let reads = entries $run "@n" | where { |e| $e.key == ["tracepoint:syscalls:sys_enter_read"] } | get 0.count
            expect that ($reads >= 11) $"dd's reads, and its libraries': ($reads)"
        }}

        {name: "check shows the plan and loads nothing", run: { |ctx|
            let plan = check-json $ctx -e 'tracepoint:syscalls:sys_enter_openat { @[comm] = count(); }'
            expect equal $plan.loaded false "loaded"
            expect equal $plan.probes [tracepoint:syscalls:sys_enter_openat]
            expect equal $plan.target.arch $ctx.vm.arch "the target's architecture"
            expect matches $plan.hash '^[0-9a-f]{16}$' "the plan hash"
            expect that ($plan.estimated_map_memory > 0) "estimated map memory"
            let text = on $ctx check -e 'tracepoint:syscalls:sys_enter_openat { @[comm] = count(); }'
            expect ok $text
            expect contains ($text.stdout + $text.stderr) "nothing was loaded or attached"
        }}

        {name: "check lists pairs", run: { |ctx|
            let plan = check-json $ctx -e 'pair r[tid] = kprobe:vfs_read with { n = args.count } -> kretprobe:vfs_read
                r:end { @[r.n] = count(); }'
            expect equal ($plan.pairs | get name) [r] "pair names"
        }}

        {name: "--approved runs only the plan checked", run: { |ctx|
            let script = $QUIET
            let plan = check-json $ctx --duration "1s" -e $script
            let approved = on $ctx run --json --duration "1s" --approved $plan.hash -e $script | parse
            expect ok $approved "the approved run"
            expect equal $approved.finished.reason time_limit
            let changed = on $ctx run --json --duration "1s" --map-entries "100" --approved $plan.hash -e $script | parse
            expect equal (refused $changed).code plan-changed
            let other = on $ctx run --json --duration "1s" --approved $plan.hash -e ($script + ' ') | parse
            expect equal (refused $other).code plan-changed
        }}

        {name: "syntax errors point at the script", run: { |ctx|
            let run = trace $ctx 'BEGIN { @x = 1 + ; }'
            let error = refused $run
            expect equal ($error | select code line column) {code: unexpected-token, line: 1, column: 18}
            let text = on $ctx run -e 'BEGIN { @x = 1 + ; }'
            expect failed $text
            expect contains $text.stderr "expected an expression"
        }}

        {name: "unknown probes are refused", run: { |ctx|
            expect equal (refused (trace $ctx 'tracepoint:nope:nope { @ = count(); }')).code probe-not-found
            expect equal (refused (trace $ctx 'kprobe:no_such_function_here { @ = count(); }')).code probe-not-found
            expect equal (refused (trace $ctx 'uprobe:libc:no_such_function { @ = count(); }')).code probe-not-found
        }}

        {name: "probe limit", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_* { @ = count(); }' --flags [--max-probes "3"]
            expect equal (refused $run).code too-many-probes
        }}

        {name: "map memory limit", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_openat { @[comm] = count(); }' --flags [--max-map-memory "4K"]
            expect equal (refused $run).code map-memory-limit
        }}

        {name: "a full map counts failed updates", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_read { @[args.count, nsecs] = count(); }' -c "dd if=/dev/zero of=/dev/null bs=1 count=50 status=none" --flags [--map-entries "8"]
            expect ok $run
            let map = $run.messages | where { |m| $m.type == map and $m.name == "@" } | last
            expect that (($map.entries | length) <= 8) "at most 8 entries"
            expect that ($map.failed_updates > 0) "failed updates are counted"
        }}

        {name: "event limit", run: { |ctx|
            let run = trace $ctx 'tracepoint:syscalls:sys_enter_read { printf("read\n"); }' -c "dd if=/dev/zero of=/dev/null bs=1 count=100 status=none" --flags [--max-events "5"]
            expect ok $run
            expect equal $run.finished.reason event_limit
            expect equal ($run.printed | length) 5 "events printed"
        }}

        {name: "time limit", run: { |ctx|
            let run = trace $ctx $QUIET --flags [--duration "1s"]
            expect ok $run
            expect equal $run.finished.reason time_limit
            let elapsed = $run.finished.elapsed_ms
            expect that ($elapsed >= 1000 and $elapsed < 1500) $"stopped after 1s, not ($elapsed)ms"
        }}

        {name: "nothing to trace", run: { |ctx|
            let run = trace $ctx 'BEGIN { printf("hi\n"); }'
            expect ok $run
            expect equal $run.finished.reason nothing_to_trace
            expect equal $run.printed ["hi\n"]
        }}

        {name: "-c reports the command's exit", run: { |ctx|
            let exited = trace $ctx $QUIET -c "sh -c 'exit 7'"
            expect ok $exited
            expect equal ($exited.finished | select reason exit_code signal) {reason: command_exited, exit_code: 7, signal: null}
            let killed = trace $ctx $QUIET -c 'kill -KILL $$'
            expect equal ($killed.finished | select reason exit_code signal) {reason: command_exited, exit_code: null, signal: SIGKILL}
            let missing = trace $ctx $QUIET -c "/no/such/program"
            expect equal $missing.finished.exit_code 127 "a missing program's status"
        }}

        {name: "-c stops a command that outlives the run", run: { |ctx|
            let run = trace $ctx $QUIET -c "sleep 37.5" --flags [--duration "500ms"]
            expect ok $run
            expect equal $run.finished.reason time_limit
            let left = vm sh $ctx.vm "pgrep -f 'sleep 37.5'"
            expect equal $left.stdout "" "a sleep left running"
        }}

        {name: "-p traces one process", run: { |ctx|
            let pid = vm out $ctx.vm "sleep 30 > /dev/null 2>&1 & echo $!" | str trim
            vm will-undo $ctx.vm $"kill ($pid) 2>/dev/null"
            let run = trace $ctx 'tracepoint:raw_syscalls:sys_enter { @[pid] = count(); }' --flags [-p $pid --duration "500ms"]
            expect ok $run
            let pids = $run.maps | get --optional "@" | default [] | get key | flatten
            expect that ($pids | all { |p| $p == ($pid | into int) }) $"only ($pid) is traced: ($pids)"
        }}

        {name: "-c and -p together are refused", run: { |ctx|
            let result = on $ctx run -c "true" -p "1" -e $QUIET
            expect failed $result
            expect contains $result.stderr "cannot be used with"
        }}

        {name: "leaves its own processes out", run: { |ctx|
            let started = { |run| $run.messages | where type == started | first }
            let run = trace $ctx $QUIET --flags [--duration "200ms"]
            let names = do $started $run | get excluded | get name
            expect that ("scry" in $names and "sudo" in $names) $"scry and sudo are left out: ($names)"
            let all = trace $ctx $QUIET --flags [--duration "200ms" --include-self]
            expect equal (do $started $all | get excluded) [] "left out with --include-self"
        }}

        {name: "-c and self-exclusion in a PID namespace", run: { |ctx|
            # As in a container: scry's process IDs aren't the ones probes
            # see, so they are looked up in its namespace.
            let run = in-namespace $ctx -c "dd if=/dev/zero of=/dev/null bs=777 count=5 status=none" -e 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { @n = count(); }'
            expect ok $run
            expect equal (entries $run "@n").0.count 5 "dd's reads"
            let run = in-namespace $ctx --duration "300ms" -e 'tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }'
            expect ok $run
            let names = entries $run "@" | get key | flatten
            expect that ("scry" not-in $names) $"scry is left out: ($names | str join ', ')"
        }}

        {name: "warns about busy probes", run: { |ctx|
            let busy = warning-codes $ctx -e 'tracepoint:sched:sched_switch { @[comm] = count(); }'
            expect that ("busy-probe" in $busy) $"a busy-probe warning: ($busy)"
            expect equal (warning-codes $ctx -p "1" -e 'tracepoint:sched:sched_switch { @[comm] = count(); }') [] "warnings with -p"
            expect equal (warning-codes $ctx -e 'tracepoint:sched:sched_switch /pid == 1/ { @[comm] = count(); }') [] "warnings with a predicate"
        }}

        {name: "probes lists and describes probes", run: { |ctx|
            let list = on $ctx probes 'syscalls:sys_enter_open*'
            expect ok $list
            expect contains $list.stdout "tracepoint:syscalls:sys_enter_openat"
            let verbose = on $ctx probes -v tracepoint:syscalls:sys_enter_openat
            expect contains $verbose.stdout "args.filename"
            let functions = on $ctx probes 'kprobe:vfs_rea*'
            expect contains $functions.stdout "kprobe:vfs_read"
            let fexit = on $ctx probes -v fexit:vfs_read
            expect contains $fexit.stdout "retval"
            let user = on $ctx probes 'uprobe:libc:mallo*'
            expect contains $user.stdout "malloc"
            let matching = on $ctx probes 'uprobe:/usr/lib/*-linux-gnu/libc.so*:mallo*'
            expect ok $matching
            expect contains $matching.stdout "-linux-gnu/libc.so.6:malloc"
            expect lacks $matching.stdout "libc.so:" "the linker script libc.so"
        }}

        {name: "doctor finds the VM ready", run: { |ctx|
            let result = on $ctx doctor
            expect ok $result "doctor"
            let json = on $ctx doctor --json
            expect ok $json "doctor --json"
            # The VMs' kernel is pinned to one that runs syscall entry
            # probes on every CPU; this fails if a VM moved off it.
            let entry = $json.stdout | lines | each { from json } | where { |c| $c.name? == "syscall-entry" } | first
            expect equal $entry.status ok $"the syscall-entry check: ($entry.detail)"
        }}

        {name: "traced text is escaped", run: { |ctx|
            let script = 'tracepoint:syscalls:sys_enter_openat { @[str(args.filename)] = count(); printf("%s\n", str(args.filename)); }'
            # A file name holding an escape sequence: the open fails, but the
            # name is traced. `exec`, so cat replaces the traced shell.
            let command = "exec cat \"$(printf '/tmp/x\\033[31my')\""
            let text = on $ctx run -c $command -e $script
            expect ok $text
            let esc = (char --integer 27)
            expect lacks $text.stdout $esc "the text output"
            expect contains $text.stdout '/tmp/x\x1b[31my' "the text output"
            let json = trace $ctx $script -c $command
            let names = entries $json "@" | get key | flatten
            expect that ($"/tmp/x($esc)[31my" in $names) $"JSON keeps the name as it is, in its own field: ($names)"
        }}
    ]
}
