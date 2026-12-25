#!/usr/bin/env nu
# Integration tests against a Lima test VM: the language and probe kinds,
# run on the VM, and remote mode, run from this machine over SSH the way a
# user would. Every test checks that creeprs left nothing behind on the VM.
#
#   nu tests/integration/run.nu ubuntu-26               all tests
#   nu tests/integration/run.nu ubuntu-26 pair          tests whose name has "pair"
#   nu tests/integration/run.nu ubuntu-26 --list        list them
#   nu tests/integration/run.nu ubuntu-26-arm64 --suite features
#
# or `just itest VM [ARGS]`. Builds the static binaries it needs first,
# unless given --no-build. Tests that change the VM record how to undo the
# change on the VM before making it, so a run that is interrupted is put
# right by the next one.

use lib/vm.nu
use lib/creeprs.nu
use suites/language.nu
use suites/probes.nu
use suites/commands.nu
use suites/remote.nu

const ROOT = path self ../..

def suites []: nothing -> list<record> {
    [
        {suite: language, tests: (language tests)}
        {suite: probes, tests: (probes tests)}
        {suite: commands, tests: (commands tests)}
        {suite: remote, tests: (remote tests)}
    ] | each { |s| $s.tests | each { |t| $t | insert suite $s.suite } } | flatten
}

# The static binary for an architecture, built with nix unless `build` is
# false.
def binary [arch: string, build: bool]: nothing -> path {
    let host_arch = ^uname -m | str trim
    let build_of = if $arch == $host_arch {
        {package: "static", link: "result"}
    } else if $arch == "aarch64" and $host_arch == "x86_64" {
        {package: "static-aarch64", link: "result-aarch64"}
    } else {
        error make {msg: $"no build of creeprs for ($arch) on ($host_arch)"}
    }
    let package = $build_of.package
    let link = $ROOT | path join $build_of.link
    if $build {
        print --stderr $"building .#($package)"
        ^nix build $"($ROOT)#($package)" --out-link $link
    }
    let bin = $link | path join bin creeprs
    if not ($bin | path exists) {
        error make {msg: $"($bin) doesn't exist: build it with `nix build .#($package) -o ($link)`"}
    }
    $bin
}

# Waits up to `wait` for creeprs to be gone from the VM, then gives what is
# still there.
def settle [vm: record, wait: duration]: nothing -> list<string> {
    let deadline = (date now) + $wait
    mut left = vm leftovers $vm
    while ($left | is-not-empty) and (date now) < $deadline {
        sleep 250ms
        $left = vm leftovers $vm
    }
    $left
}

def main [
    vm_name: string = "ubuntu-26"  # the VM: creeprs-VM_NAME
    ...filters: string             # run only tests whose name contains one of these
    --suite (-s): string           # run only this suite
    --list (-l)                    # list the tests and stop
    --no-build                     # use the binaries already built
    --keep-going (-k)              # don't stop at the first failure
] {
    let chosen = suites
        | where { |t| $suite == null or $t.suite == $suite }
        | where { |t| ($filters | is-empty) or ($filters | any { |f| $t.name | str contains $f }) }
    if $list {
        return ($chosen | select suite name)
    }
    if ($chosen | is-empty) {
        error make --unspanned {msg: "no test matches"}
    }

    let target = vm find $vm_name
    let host_arch = ^uname -m | str trim
    let work = mktemp --directory --tmpdir creeprs-itest.XXXXXX
    # Keep these runs out of the user's own run log.
    $env.XDG_STATE_HOME = $work | path join state
    let ctx = {
        vm: $target
        bin: (binary $host_arch (not $no_build))
        vm_bin: /tmp/creeprs
        same_arch: ($target.arch == $host_arch)
        work: $work
    }
    let vm_bin = if $ctx.same_arch { $ctx.bin } else { binary $target.arch (not $no_build) }
    vm copy $target $vm_bin $ctx.vm_bin
    vm undo $target
    let before = settle $target 0sec
    if ($before | is-not-empty) {
        error make --unspanned {msg: $"creeprs is already running on ($target.lima):\n($before | str join "\n")"}
    }

    print $"testing on ($target.lima) \(($target.arch)\)\n"
    mut results = []
    for test in $chosen {
        let label = $"($test.suite) ($test.name)"
        let start = date now
        let outcome = try {
            do $test.run $ctx
            {status: ok, message: ""}
        } catch { |err|
            let message = $err.msg
            if ($message starts-with "SKIP: ") {
                {status: skip, message: ($message | str substring 6..)}
            } else {
                {status: FAIL, message: $message}
            }
        }
        vm undo $target
        let left = settle $target 10sec
        let outcome = if ($left | is-not-empty) and $outcome.status != FAIL {
            {status: FAIL, message: $"left behind on the VM:\n($left | str join "\n")"}
        } else {
            $outcome
        }
        let took = (date now) - $start | format duration sec | str replace " " ""
        match $outcome.status {
            ok => { print $"ok    ($label) \(($took)\)" }
            skip => { print $"skip  ($label): ($outcome.message)" }
            _ => {
                print $"FAIL  ($label) \(($took)\)"
                print ($outcome.message | lines | each { |l| $"      ($l)" } | str join "\n")
            }
        }
        $results = $results | append ($outcome | insert test $label)
        if $outcome.status == FAIL and not $keep_going {
            break
        }
    }

    rm --recursive --force $work
    let failed = $results | where status == FAIL
    let skipped = $results | where status == skip
    let passed = $results | where status == ok
    print $"\n($passed | length) passed, ($failed | length) failed, ($skipped | length) skipped on ($target.lima)"
    if ($failed | is-not-empty) {
        if not $keep_going and ($results | length) < ($chosen | length) {
            print "stopped at the first failure; --keep-going runs the rest"
        }
        exit 1
    }
}
