#!/bin/sh
# Like `ssh -T`, but runs scry's Python bootstrap under a seccomp filter
# that refuses the system call named in $SCRY_TEST_BLOCK, such as
# memfd_create or execveat, the way a security module might. The remote
# tests use it as --ssh-command, to check that the bootstrap falls back to
# a temp file.
block=${SCRY_TEST_BLOCK:?set SCRY_TEST_BLOCK to a system call}

# Every argument but the last is for ssh; the last is the remote command.
n=$#
for arg; do
  shift
  n=$((n - 1))
  if [ "$n" -eq 0 ]; then last=$arg; else set -- "$@" "$arg"; fi
done

case $last in
  "sudo -n python3 "*)
    last="sudo -n systemd-run --quiet --pipe --wait --collect -p SystemCallFilter=~$block -p SystemCallErrorNumber=EPERM python3 ${last#"sudo -n python3 "}"
    ;;
esac
exec ssh -T "$@" "$last"
