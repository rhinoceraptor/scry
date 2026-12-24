# Running creeprs for a test: on the VM itself, the way the feature tests
# do, or from this machine over SSH, the way a user would.
#
# Every test gets a context record:
#   vm         the VM, from `vm find`
#   bin        the local binary, for runs over SSH
#   vm_bin     where the VM's binary is, for runs on the VM
#   same_arch  whether the local binary can run on the VM, which runs over
#              SSH need: creeprs sends itself to the host
#   work       a scratch directory for this run of the suite

use vm.nu

const HERE = path self .

# Runs creeprs on the VM as root: `creeprs on $ctx check -e '...'`.
export def --wrapped on [ctx: record, ...args: string]: nothing -> record {
    vm cmd $ctx.vm sudo $ctx.vm_bin ...$args
}

# Runs creeprs from this machine against the VM over SSH. `subcommand` is
# `run`, `check`, `doctor` or `probes`; the SSH options go right after it,
# since what follows a script is its arguments.
export def --wrapped remote [ctx: record, subcommand: string, ...args: string]: nothing -> record {
    ^$ctx.bin $subcommand ...(ssh-args $ctx) ...$args | complete
}

# `--ssh-command` and `--host` for the VM.
export def ssh-args [ctx: record, --ssh: string = "ssh"]: nothing -> list<string> {
    [--ssh-command $"($ssh) -F ($ctx.vm.ssh_config)" --host $ctx.vm.host]
}

# Runs a script on the VM with --json, optionally with `-c COMMAND`, and
# sorts out what came back. See `parse`.
export def trace [
    ctx: record
    script: string
    --command (-c): string   # run this with -c, and trace only it
    --flags: list<string> = []   # more flags, such as --max-events 3
    --params: list<string> = []  # the script's arguments
]: nothing -> record {
    let command = if $command == null { [] } else { [-c $command] }
    on $ctx run --json ...$flags ...$command -e $script ...$params | parse
}

# A run's JSON lines, sorted out:
#   exit_code, stdout, stderr  as the process left them
#   messages   every JSON object, in order
#   printed    the text of each printf
#   maps       each map's entries, as last reported, by name
#   pairs      each pair's final counts, by name
#   finished   the `finished` message, if the run got that far
#   errors, warnings, notices
export def parse []: record -> record {
    let result = $in
    let messages = $result.stdout | lines | where { |line| $line starts-with "{" } | each { from json }
    let of_type = { |type| $messages | where { |m| $m.type == $type } }
    {
        exit_code: $result.exit_code
        stdout: $result.stdout
        stderr: $result.stderr
        messages: $messages
        printed: (do $of_type printf | each { |m| $m.text })
        maps: (do $of_type map | reduce --fold {} { |m, maps| $maps | upsert $m.name $m.entries })
        pairs: (do $of_type pair | reduce --fold {} { |p, pairs| $pairs | upsert $p.name $p })
        finished: (do $of_type finished | get --optional 0)
        errors: (do $of_type error)
        warnings: (do $of_type warning)
    }
}

# A map's entries from a parsed run, failing if the run didn't report it.
export def entries [run: record, map: string]: nothing -> list<record> {
    let found = $run.maps | get --optional $map
    if $found == null {
        let reported = $run.maps | columns | str join ", "
        error make --unspanned {msg: $"the run reported no map ($map) \(it reported: ($reported)\)\nstderr:\n($run.stderr)"}
    }
    $found
}

# The entry of `map` whose key is `key`, or null.
export def entry [run: record, map: string, key: list<any>]: nothing -> any {
    entries $run $map | where { |e| $e.key == $key } | get --optional 0
}

# Starts a local command in the background. Gives a job for `signal`,
# `finish` and `child`.
export def start [...command: string]: nothing -> record {
    let dir = mktemp --directory --tmpdir creeprs-job.XXXXXX
    ^sh ($HERE | path join background.sh) $dir ...$command
    {dir: $dir, pid: (open --raw ($dir | path join pid) | str trim | into int)}
}

# Sends a signal, such as INT or KILL, to a job.
export def signal [job: record, signal: string] {
    ^kill $"-($signal)" $job.pid
}

# The process ID of a job's child called `name`, such as its ssh.
export def child [job: record, name: string]: nothing -> int {
    ^pgrep -P $job.pid -x $name | lines | first | into int
}

# The output of a job so far.
export def output [job: record]: nothing -> string {
    open --raw ($job.dir | path join out)
}

# Waits until a job's output says `text`, such as "Attached".
export def wait-for [job: record, text: string, --timeout: duration = 60sec] {
    let deadline = (date now) + $timeout
    while not (output $job | str contains $text) {
        if (date now) > $deadline {
            error make --unspanned {msg: $"the job didn't say \"($text)\" within ($timeout):\n(output $job)"}
        }
        sleep 100ms
    }
}

# Waits for a job to exit. Gives its exit code and output.
export def finish [job: record, --timeout: duration = 90sec]: nothing -> record {
    let status = $job.dir | path join status
    let deadline = (date now) + $timeout
    while not ($status | path exists) or (open --raw $status | str trim) == "" {
        if (date now) > $deadline {
            ^kill -KILL $job.pid
            error make --unspanned {msg: $"the job didn't finish within ($timeout)"}
        }
        sleep 100ms
    }
    let result = {
        exit_code: (open --raw $status | str trim | into int)
        stdout: (open --raw ($job.dir | path join out))
        stderr: ""
    }
    rm --recursive $job.dir
    $result
}
