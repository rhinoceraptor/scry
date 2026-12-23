# TODO:COMMENT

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

# TODO:COMMENT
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

# TODO:COMMENT
vm-info vm=default_vm:
    limactl shell --workdir /tmp creeprs-{{vm}} sh -c 'uname -mr; ls -l /sys/kernel/btf/vmlinux'

# TODO:COMMENT
vm-run vm=default_vm seconds="5": static
    limactl copy result/bin/creeprs creeprs-{{vm}}:/tmp/creeprs
    limactl shell --workdir /tmp creeprs-{{vm}} sudo /tmp/creeprs count-syscalls {{seconds}}

# TODO:COMMENT
vm-test vm=default_vm: static-tests
    limactl copy result-tests/bin/creeprs-tests creeprs-{{vm}}:/tmp/creeprs-tests
    limactl shell --workdir /tmp creeprs-{{vm}} sudo /tmp/creeprs-tests --ignored --test-threads=1
