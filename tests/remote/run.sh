#!/usr/bin/env bash
# Remote failure tests. Runs creeprs on this machine against a Lima VM over
# SSH, the way a user would, and checks that each run ends cleanly and
# leaves nothing behind on the VM: no agent, no BPF program, no temp copy.
#
#   tests/remote/run.sh [VM]       (VM defaults to debian-13)
#
# Needs the static binary (`just static`). Some tests change the VM for a
# moment (hiding Python, a sysctl, root's SSH keys) and put it back, also
# when interrupted.

set -uo pipefail

vm=${1:-debian-13}
name=creeprs-$vm
cfg=$HOME/.lima/$name/ssh.config
host=lima-$name
here=$(cd "$(dirname "$0")" && pwd)
bin=${CREEPRS_BIN:-$here/../../result/bin/creeprs}
work=$(mktemp -d)
# Keep these runs out of the user's own run log.
export XDG_STATE_HOME=$work/state
script='tracepoint:sched:sched_switch { @[comm] = count(); }'
failures=0

on_vm() { limactl shell --workdir /tmp "$name" "$@" 2>/dev/null; }
run() { "$bin" run --ssh-command "ssh -F $cfg" --host "$host" "$@"; }
# Starts a run in the background, with its output in $out and its process
# ID in $pid. The binary is started directly, not through a function, so
# that $pid is creeprs itself and signals reach it.
start() {
  "$bin" run --ssh-command "ssh -F $cfg" --host "$host" "$@" >"$out" 2>&1 &
  pid=$!
}
pass() { echo "ok   $1"; }
fail() {
  echo "FAIL $1"
  failures=$((failures + 1))
}

# What is left of ours on the VM, if anything.
left_behind() {
  sleep 1
  on_vm sh -c '
    pgrep -a -x creeprs
    ls -d /tmp/creeprs.* /var/tmp/creeprs.* /dev/shm/creeprs.* 2>/dev/null
    if [ -x /usr/sbin/bpftool ]; then sudo /usr/sbin/bpftool prog show | grep -E "name p[0-9]+ "; fi
    sudo find /sys/fs/bpf -mindepth 1'
}

expect_clean() {
  local leftover
  leftover=$(left_behind)
  if [ -z "$leftover" ]; then pass "$1: nothing left behind"; else fail "$1: left behind: $leftover"; fi
}

expect_output() { # TEST FILE TEXT
  if grep -qF -- "$3" "$2"; then
    pass "$1: says \"$3\""
  else
    fail "$1: doesn't say \"$3\":"
    sed 's/^/    /' "$2"
  fi
}

expect_no_output() { # TEST FILE TEXT
  if grep -qF -- "$3" "$2"; then
    fail "$1: says \"$3\":"
    sed 's/^/    /' "$2"
  else
    pass "$1: doesn't say \"$3\""
  fi
}

# Things to put back on the VM, also if the tests are interrupted.
python_hidden=
noexec_was=
root_keys=
restore() {
  if [ -n "$python_hidden" ]; then on_vm sudo umount "$python_hidden"; python_hidden=; fi
  if [ -n "$noexec_was" ]; then on_vm sudo sysctl -qw "vm.memfd_noexec=$noexec_was"; noexec_was=; fi
  if [ -n "$root_keys" ]; then
    if [ "$root_keys" = saved ]; then
      on_vm sudo mv /root/.ssh/authorized_keys.creeprs-test /root/.ssh/authorized_keys
    else
      on_vm sudo rm -f /root/.ssh/authorized_keys
    fi
    root_keys=
  fi
}
trap 'restore; rm -rf "$work"' EXIT
trap 'exit 130' INT TERM

[ -x "$bin" ] || { echo "no binary at $bin; run \`just static\` first" >&2; exit 2; }
echo "testing against $host with $bin"
out=$work/out

# --- Delivery ---------------------------------------------------------------

t=memfd
start --duration 4s -e "$script"
sleep 2
exe=$(on_vm sh -c 'sudo readlink /proc/$(pgrep -o -x creeprs)/exe')
wait $pid
case $exe in /memfd:*) pass "$t: runs from $exe" ;; *) fail "$t: runs from '$exe'" ;; esac
expect_output $t "$out" "Stopped after 4.0s"
expect_no_output $t "$out" "runs from a file"
expect_clean $t

t=temp-file
run --duration 1s --temp-file -e "$script" >"$out" 2>&1
expect_output $t "$out" "runs from a file in"
expect_output $t "$out" "Stopped after 1.0s"
expect_clean $t

t=no-python
python=$(on_vm readlink -f /usr/bin/python3)
on_vm sudo mount --bind /bin/false "$python" && python_hidden=$python
run --duration 1s -e "$script" >"$out" 2>&1
restore
expect_output $t "$out" "Python 3.8 or later, needed to run from memory, isn't on the host"
expect_output $t "$out" "Stopped after 1.0s"
expect_clean $t

for call in memfd_create execveat; do
  t="blocked-$call"
  CREEPRS_TEST_BLOCK=$call "$bin" run --ssh-command "$here/blocking-ssh -F $cfg" --host "$host" \
    --duration 1s -e "$script" >"$out" 2>&1
  expect_output "$t" "$out" "running from memory failed ([Errno 1] Operation not permitted"
  expect_output "$t" "$out" "Stopped after 1.0s"
  expect_clean "$t"
done

if on_vm test -e /proc/sys/vm/memfd_noexec; then
  t=memfd-noexec-2
  was=$(on_vm cat /proc/sys/vm/memfd_noexec)
  on_vm sudo sysctl -qw vm.memfd_noexec=2 && noexec_was=$was
  run --duration 1s -e "$script" >"$out" 2>&1
  restore
  expect_output $t "$out" "vm.memfd_noexec = 2 on the host forbids running from memory"
  expect_output $t "$out" "Stopped after 1.0s"
  expect_clean $t
  now=$(on_vm cat /proc/sys/vm/memfd_noexec)
  [ "$now" = "$was" ] || fail "$t: vm.memfd_noexec is $now, not $was as before"
else
  echo "skip memfd-noexec-2: the kernel has no vm.memfd_noexec"
fi

# --- Privileges -------------------------------------------------------------

# Root logs in with the Lima key for the moment; root's own keys, if any,
# are put back afterwards.
t=root
on_vm sudo install -d -m 700 /root/.ssh
if on_vm sudo test -e /root/.ssh/authorized_keys; then
  on_vm sudo cp -p /root/.ssh/authorized_keys /root/.ssh/authorized_keys.creeprs-test &&
    root_keys=saved
else
  root_keys=added
fi
on_vm sudo tee /root/.ssh/authorized_keys <"$HOME/.lima/_config/user.pub" >/dev/null
# Lima's ControlPath has no user in it, so without ControlPath=none this
# would reuse the master connection of the Lima user.
"$bin" run --ssh-command "ssh -F $cfg -o ControlPath=none" --host "root@$host" --duration 1s \
  -e "$script" >"$out" 2>&1
restore
expect_output $t "$out" "Stopped after 1.0s"
# Without sudo, it isn't among the processes left out.
expect_no_output $t "$out" "sudo ("
expect_clean $t

# --- Stopping and disconnects -----------------------------------------------

t=ctrl-c
start -e "$script"
sleep 3
kill -INT $pid
wait $pid
expect_output $t "$out" "(Ctrl-C)"
expect_clean $t

t=local-kill-9
start -e "$script"
sleep 3
kill -9 $pid
wait $pid 2>/dev/null
sleep 2
expect_clean $t

t=ssh-killed
start -e "$script"
sleep 3
pkill -9 -P $pid -x ssh
wait $pid
status=$?
[ $status -ne 0 ] && pass "$t: fails ($status)" || fail "$t: exits 0"
expect_output $t "$out" "the agent exited before it finished"
expect_clean $t

# The connection goes quiet without closing, as when a laptop sleeps. The
# run's ssh holds its own connection, so stopping it stops only this link.
t=quiet-link
"$bin" run --ssh-command "ssh -F $cfg -o ControlMaster=no" --host "$host" -e "$script" \
  >"$out" 2>&1 &
pid=$!
sleep 3
ssh_pid=$(pgrep -P $pid -x ssh)
kill -STOP "$ssh_pid"
sleep 45
expect_clean "$t (agent gave up)"
kill -CONT "$ssh_pid"
wait $pid
expect_output $t "$out" "nothing heard from the local side for 30s"
expect_output $t "$out" "the connection to this machine was lost"

t=agent-killed
start -e "$script"
sleep 3
on_vm sudo pkill -9 -x creeprs
wait $pid
status=$?
[ $status -ne 0 ] && pass "$t: fails ($status)" || fail "$t: exits 0"
expect_output $t "$out" "the agent exited before it finished"
expect_clean $t

echo
if [ $failures -eq 0 ]; then
  echo "all remote tests passed on $vm"
else
  echo "$failures remote checks failed on $vm"
  exit 1
fi
