#!/usr/bin/env nu
# Like `ssh -T`, but runs scry's Python bootstrap under a seccomp filter
# that refuses the system call named in $SCRY_TEST_BLOCK, such as
# memfd_create or execveat, the way a security module might. The remote
# tests use it as --ssh-command, to check that the bootstrap falls back to
# a temp file.
def --wrapped main [...args: string] {
    let block = $env.SCRY_TEST_BLOCK
    let last = $args | last
    let prefix = "sudo -n python3 "
    let last = if ($last starts-with $prefix) {
        let rest = $last | str substring ($prefix | str length)..
        $"sudo -n systemd-run --quiet --pipe --wait --collect -p SystemCallFilter=~($block) -p SystemCallErrorNumber=EPERM python3 ($rest)"
    } else {
        $last
    }
    exec ssh -T ...($args | drop) $last
}
