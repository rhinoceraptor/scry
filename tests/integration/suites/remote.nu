# Remote mode: scry on this machine against the VM over SSH, the way a
# user would run it. Covers delivery and its fallbacks, privileges, the run
# log, and every way a run can end: Ctrl-C, kill -9, a lost or quiet
# connection, a killed agent. The runner checks after each test that the VM
# is left clean.

use ../lib/scry.nu [remote ssh-args parse start signal child finish output wait-for]
use ../lib/vm.nu
use ../lib/expect.nu

const HERE = path self .
const SCRIPT = 'tracepoint:sched:sched_switch { @[comm] = count(); }'

# scry sends itself to the host, so it must be able to run there.
def same-arch [ctx: record] {
    if not $ctx.same_arch {
        expect skip $"this machine is (^uname -m | str trim) and the VM ($ctx.vm.arch): runs over SSH need one architecture"
    }
}

# Starts a run over SSH in the background, and waits until it has attached.
def --wrapped start-run [ctx: record, --ssh: string = "ssh", ...args: string]: nothing -> record {
    let job = start $ctx.bin run ...(ssh-args $ctx --ssh $ssh) ...$args
    wait-for $job "Attached"
    $job
}

def says [result: record, ...texts: string] {
    for text in $texts {
        expect contains ($result.stdout + $result.stderr) $text
    }
}

def without [result: record, ...texts: string] {
    for text in $texts {
        expect lacks ($result.stdout + $result.stderr) $text
    }
}

const SUDO_USER = "scrypw"
const SUDO_PASSWORD = "scry-test-password"

# Adds a user who logs in with the Lima key, but whose sudo wants a password.
def sudo-user [ctx: record] {
    vm will-undo $ctx.vm $"pkill -KILL -u ($SUDO_USER); userdel -f -r ($SUDO_USER); rm -f /etc/sudoers.d/scry-test"
    vm out $ctx.vm $"sudo useradd -m -s /bin/sh ($SUDO_USER) && echo ($SUDO_USER):($SUDO_PASSWORD) | sudo chpasswd" | ignore
    vm out $ctx.vm $"echo '($SUDO_USER) ALL=\(ALL\) ALL' | sudo tee /etc/sudoers.d/scry-test > /dev/null" | ignore
    let key = open --raw ($env.HOME | path join .lima _config user.pub) | str trim
    let ssh_dir = $"/home/($SUDO_USER)/.ssh"
    vm out $ctx.vm $"sudo install -d -m 700 -o ($SUDO_USER) ($ssh_dir) && echo (vm quote $key) | sudo tee ($ssh_dir)/authorized_keys > /dev/null && sudo chown ($SUDO_USER) ($ssh_dir)/authorized_keys" | ignore
}

# Runs a script as the sudo user in a terminal of its own, typing each of
# `typed` a few seconds in, when sudo should be asking.
def run-typing [ctx: record, typed: list<string>]: nothing -> record {
    # Lima's ControlPath has no user in it, so without ControlPath=none
    # this would reuse the Lima user's master connection.
    let scry = [$ctx.bin run --ssh-command $"ssh -F ($ctx.vm.ssh_config) -o ControlPath=none" --host $"($SUDO_USER)@($ctx.vm.host)" --duration "1s" -e $SCRIPT]
        | each { |arg| vm quote $arg } | str join " "
    let lines = $typed | each { |line| vm quote $line } | str join " "
    let code = $"\(sleep 5; printf '%s\\n' ($lines)\) | script -qefc (vm quote $scry) /dev/null"
    ^sh -c $code | complete
}

export def tests []: nothing -> list<record> {
    [
        {name: "runs from memory", run: { |ctx|
            same-arch $ctx
            let job = start-run $ctx --duration "4s" -e $SCRIPT
            let exe = vm out $ctx.vm 'sudo readlink /proc/$(pgrep -o -x scry)/exe' | str trim
            let result = finish $job
            expect ok $result
            expect matches $exe '^/memfd:scry' "the agent's executable"
            says $result "Stopped after 4.0s"
            without $result "runs from a file"
        }}

        {name: "--temp-file", run: { |ctx|
            same-arch $ctx
            let result = remote $ctx run --duration "1s" --temp-file -e $SCRIPT
            expect ok $result
            says $result "runs from a file in" "Stopped after 1.0s"
        }}

        {name: "without Python", run: { |ctx|
            same-arch $ctx
            let python = vm out $ctx.vm "readlink -f /usr/bin/python3" | str trim
            vm will-undo $ctx.vm $"umount ($python)"
            vm out $ctx.vm $"sudo mount --bind /bin/false ($python)" | ignore
            let result = remote $ctx run --duration "1s" -e $SCRIPT
            vm undo $ctx.vm
            expect ok $result
            says $result "Python 3.8 or later, needed to run from memory, isn't on the host" "Stopped after 1.0s"
        }}

        {name: "seccomp blocks memfd_create", run: { |ctx|
            same-arch $ctx
            let ssh = $"($HERE | path join .. blocking-ssh.nu)"
            let result = with-env {SCRY_TEST_BLOCK: memfd_create} {
                ^$ctx.bin run --ssh-command $"nu ($ssh) -F ($ctx.vm.ssh_config)" --host $ctx.vm.host --duration "1s" -e $SCRIPT | complete
            }
            expect ok $result
            says $result "running from memory failed ([Errno 1] Operation not permitted" "Stopped after 1.0s"
        }}

        {name: "seccomp blocks execveat", run: { |ctx|
            same-arch $ctx
            let ssh = $"($HERE | path join .. blocking-ssh.nu)"
            let result = with-env {SCRY_TEST_BLOCK: execveat} {
                ^$ctx.bin run --ssh-command $"nu ($ssh) -F ($ctx.vm.ssh_config)" --host $ctx.vm.host --duration "1s" -e $SCRIPT | complete
            }
            expect ok $result
            says $result "running from memory failed ([Errno 1] Operation not permitted" "Stopped after 1.0s"
        }}

        {name: "vm.memfd_noexec = 2", run: { |ctx|
            same-arch $ctx
            let was = vm sh $ctx.vm "cat /proc/sys/vm/memfd_noexec"
            if $was.exit_code != 0 {
                expect skip "the kernel has no vm.memfd_noexec"
            }
            let was = $was.stdout | str trim
            vm will-undo $ctx.vm $"sysctl -qw vm.memfd_noexec=($was)"
            vm out $ctx.vm "sudo sysctl -qw vm.memfd_noexec=2" | ignore
            let result = remote $ctx run --duration "1s" -e $SCRIPT
            vm undo $ctx.vm
            expect ok $result
            says $result "vm.memfd_noexec = 2 on the host forbids running from memory" "Stopped after 1.0s"
            expect equal (vm out $ctx.vm "cat /proc/sys/vm/memfd_noexec" | str trim) $was "vm.memfd_noexec afterwards"
        }}

        {name: "as root, without sudo", run: { |ctx|
            same-arch $ctx
            # Root logs in with the Lima key for the moment.
            vm out $ctx.vm "sudo install -d -m 700 /root/.ssh" | ignore
            if (vm sh $ctx.vm "sudo test -e /root/.ssh/authorized_keys").exit_code == 0 {
                vm out $ctx.vm "sudo cp -p /root/.ssh/authorized_keys /root/.ssh/authorized_keys.scry-test" | ignore
                vm will-undo $ctx.vm "mv /root/.ssh/authorized_keys.scry-test /root/.ssh/authorized_keys"
            } else {
                vm will-undo $ctx.vm "rm -f /root/.ssh/authorized_keys"
            }
            let key = open --raw ($env.HOME | path join .lima _config user.pub) | str trim
            vm out $ctx.vm $"echo (vm quote $key) | sudo tee /root/.ssh/authorized_keys > /dev/null" | ignore
            # Lima's ControlPath has no user in it, so without ControlPath=none
            # this would reuse the Lima user's master connection.
            let result = ^$ctx.bin run --ssh-command $"ssh -F ($ctx.vm.ssh_config) -o ControlPath=none" --host $"root@($ctx.vm.host)" --duration "1s" -e $SCRIPT | complete
            vm undo $ctx.vm
            expect ok $result
            says $result "Stopped after 1.0s"
            # Without sudo, it isn't among the processes left out.
            without $result "sudo ("
        }}

        {name: "asks for the sudo password", run: { |ctx|
            same-arch $ctx
            sudo-user $ctx
            let result = run-typing $ctx [$SUDO_PASSWORD]
            vm undo $ctx.vm
            expect ok $result
            says $result $"sudo password for ($SUDO_USER)@" "Stopped after 1.0s"
            without $result $SUDO_PASSWORD
        }}

        {name: "refuses a wrong sudo password", run: { |ctx|
            same-arch $ctx
            sudo-user $ctx
            let result = run-typing $ctx [wrong wrong wrong]
            vm undo $ctx.vm
            expect failed $result
            says $result "sudo password for"
            without $result "Attached"
        }}

        {name: "won't ask for a sudo password without a terminal", run: { |ctx|
            same-arch $ctx
            sudo-user $ctx
            let result = ^setsid -w $ctx.bin run --ssh-command $"ssh -F ($ctx.vm.ssh_config) -o ControlPath=none" --host $"($SUDO_USER)@($ctx.vm.host)" --duration "1s" -e $SCRIPT | complete
            vm undo $ctx.vm
            expect failed $result
            says $result "no terminal to ask for it on"
        }}

        {name: "check over SSH loads nothing", run: { |ctx|
            same-arch $ctx
            let result = remote $ctx check -e $SCRIPT
            expect ok $result
            says $result "nothing was loaded or attached" $ctx.vm.host
        }}

        {name: "doctor and probes over SSH", run: { |ctx|
            same-arch $ctx
            let doctor = remote $ctx doctor
            expect ok $doctor "doctor"
            let probes = remote $ctx probes -v tracepoint:syscalls:sys_enter_openat
            expect ok $probes "probes"
            says $probes "args.filename"
        }}

        {name: "--json and --approved over SSH", run: { |ctx|
            same-arch $ctx
            let script = 'BEGIN { printf("hello %s\n", str($1)); } tracepoint:sched:sched_process_exit /pid == 1/ { @ = count(); }'
            let check = remote $ctx check --json --duration "1s" -e $script there
            expect ok $check "check"
            let plan = $check.stdout | lines | each { from json } | where type == check | first
            expect equal $plan.target.hostname $ctx.vm.host "the plan's host"
            let run = remote $ctx run --json --duration "1s" --approved $plan.hash -e $script there | parse
            expect ok $run "the approved run"
            expect equal $run.printed ["hello there\n"]
            expect equal $run.finished.reason time_limit
            let changed = remote $ctx run --json --duration "2s" --approved $plan.hash -e $script there | parse
            expect failed $changed "a changed run"
            expect equal ($run.errors | get --optional 0.code) null "the approved run's errors"
            expect equal ($changed.errors | first | get code) plan-changed
        }}

        {name: "the run log", run: { |ctx|
            same-arch $ctx
            let log = $env.XDG_STATE_HOME | path join scry runs.jsonl
            rm --force $log
            let result = remote $ctx run --duration "1s" -e $SCRIPT
            expect ok $result
            let lines = open --raw $log | lines | each { from json }
            expect equal ($lines | get event) [start end] "the log's events"
            expect equal ($lines.0.host) $ctx.vm.host "the logged host"
            expect equal ($lines.0.script) $SCRIPT "the logged script"
            expect equal ($lines.1.outcome) finished "the logged outcome"
            expect equal (ls -l $log | first | get mode) "rw-------" "the log's permissions"
        }}

        {name: "-c is refused over SSH", run: { |ctx|
            let result = remote $ctx run -c "true" -e $SCRIPT
            expect failed $result
            says $result "start it there and trace it with `-p PID`"
        }}

        {name: "refuses another architecture", run: { |ctx|
            if $ctx.same_arch {
                expect skip "the VM has this machine's architecture"
            }
            let result = remote $ctx check -e $SCRIPT
            expect failed $result
            says $result "only the same architecture is supported"
        }}

        {name: "Ctrl-C", run: { |ctx|
            same-arch $ctx
            let job = start-run $ctx -e $SCRIPT
            signal $job INT
            let result = finish $job
            expect ok $result
            says $result "(Ctrl-C)"
        }}

        {name: "Ctrl-C in a terminal", run: { |ctx|
            same-arch $ctx
            # Typed in a terminal, unlike the signal above. With stderr a
            # terminal, the newline after the echoed ^C once took a lock the
            # printing thread held, so the stop and the pings never went out.
            let scry = [$ctx.bin run ...(ssh-args $ctx) -e $SCRIPT] | each { |arg| vm quote $arg } | str join " "
            let code = $"\(sleep 5; printf '\\003'\) | timeout 25 script -qefc (vm quote $scry) /dev/null"
            let result = ^sh -c $code | complete
            expect ok $result
            says $result "Stopping the remote run" "(Ctrl-C)"
        }}

        {name: "kill -9 of the local side", run: { |ctx|
            same-arch $ctx
            let job = start-run $ctx -e $SCRIPT
            signal $job KILL
            finish $job | ignore
        }}

        {name: "ssh killed", run: { |ctx|
            same-arch $ctx
            let job = start-run $ctx -e $SCRIPT
            ^kill -KILL (child $job ssh)
            let result = finish $job
            expect failed $result
            says $result "the agent exited before it finished"
        }}

        {name: "a quiet link", run: { |ctx|
            same-arch $ctx
            # The connection goes quiet without closing, as when a laptop
            # sleeps. The run's ssh holds its own connection, so stopping it
            # stops only this link.
            let job = start-run $ctx --ssh "ssh -o ControlMaster=no" -e $SCRIPT
            let ssh = child $job ssh
            ^kill -STOP $ssh
            # The agent gives up after "30s" of quiet.
            sleep 40sec
            let left = vm leftovers $ctx.vm
            ^kill -CONT $ssh
            let result = finish $job
            expect equal $left [] "left on the VM while the link was quiet"
            says $result "nothing heard from the local side for 30s" "the connection to this machine was lost"
        }}

        {name: "agent killed", run: { |ctx|
            same-arch $ctx
            let job = start-run $ctx -e $SCRIPT
            vm out $ctx.vm "sudo pkill -9 -x scry" | ignore
            let result = finish $job
            expect failed $result
            says $result "the agent exited before it finished"
        }}
    ]
}
