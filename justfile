# Build, test and VM recipes. Run `just` to list them.
#
# The VM recipes take a VM name matching a file in lima/, for example
# `just vm-run debian-11`. Never run privileged traces on the host.

default_vm := "debian-13"

default:
    @just --list

build:
    cargo build

test:
    cargo test

clippy:
    cargo clippy --all-targets -- -D warnings

fmt:
    cargo fmt

check:
    nix flake check

static:
    nix build .#static

static-tests:
    nix build .#static-tests -o result-tests

# Create a test VM from lima/<vm>.yaml (doesn't boot it)
vm-create vm=default_vm:
    limactl create --tty=false --name=creeprs-{{vm}} lima/{{vm}}.yaml

vm-start vm=default_vm:
    limactl start --tty=false creeprs-{{vm}}

vm-stop vm=default_vm:
    limactl stop creeprs-{{vm}}

vm-delete vm=default_vm:
    limactl delete --force creeprs-{{vm}}

vm-shell vm=default_vm:
    limactl shell --workdir /tmp creeprs-{{vm}}

# Show the VM's kernel, architecture and whether it has BTF
vm-info vm=default_vm:
    limactl shell --workdir /tmp creeprs-{{vm}} sh -c 'uname -mr; ls -l /sys/kernel/btf/vmlinux'

default_script := "tracepoint:raw_syscalls:sys_enter /pid != 0/ { @[comm] = count(); }"

# Build the static binary, copy it into the VM and run a script there as root,
# for example: just vm-run debian-11 10s 'tracepoint:sched:sched_switch { @[comm] = count(); }'
# The old copy is removed first: it is read-only, like everything in the nix
# store, and scp (used when the VM has no rsync) can't overwrite it.
vm-run vm=default_vm duration="5s" script=default_script *flags="": static
    limactl shell --workdir /tmp creeprs-{{vm}} rm -f /tmp/creeprs
    limactl copy result/bin/creeprs creeprs-{{vm}}:/tmp/creeprs
    limactl shell --workdir /tmp creeprs-{{vm}} sudo /tmp/creeprs run --duration {{duration}} {{flags}} -e {{quote(script)}}

# Run a script from examples/ in the VM as root, for example:
# just vm-example debian-13 opens 10s
vm-example vm=default_vm name="syscalls-by-process" duration="10s" *flags="": static
    limactl shell --workdir /tmp creeprs-{{vm}} rm -f /tmp/creeprs /tmp/creeprs-example.trace
    limactl copy result/bin/creeprs creeprs-{{vm}}:/tmp/creeprs
    limactl copy examples/{{name}}.trace creeprs-{{vm}}:/tmp/creeprs-example.trace
    limactl shell --workdir /tmp creeprs-{{vm}} sudo /tmp/creeprs run --duration {{duration}} {{flags}} /tmp/creeprs-example.trace

# Build the static test binary, copy it into the VM and run the #[ignore] root tests
vm-test vm=default_vm: static-tests
    limactl shell --workdir /tmp creeprs-{{vm}} rm -f /tmp/creeprs-tests
    limactl copy result-tests/bin/creeprs-tests creeprs-{{vm}}:/tmp/creeprs-tests
    limactl shell --workdir /tmp creeprs-{{vm}} sudo /tmp/creeprs-tests --ignored --test-threads=1

# Build the static binary and run the remote failure tests from this machine
# against the VM over SSH: delivery fallbacks, root, disconnects, kill -9
remote-test vm=default_vm: static
    tests/remote/run.sh {{vm}}
