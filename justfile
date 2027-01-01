# Build, test and VM recipes. Run `just` to list them.
#
# The VM recipes take a VM name matching a file in lima/, for example
# `just vm-run ubuntu-26`. Never run privileged traces on the host.

default_vm := "ubuntu-26"

default:
    @just --list

build:
    cargo build

test:
    cargo test

# Unprivileged test coverage: a summary, and HTML in target/llvm-cov/unit
coverage:
    cargo llvm-cov clean --workspace
    cargo llvm-cov --no-report
    cargo llvm-cov report --summary-only
    cargo llvm-cov report --html --output-dir target/llvm-cov/unit
    @echo "HTML report: target/llvm-cov/unit/html/index.html"

clippy:
    cargo clippy --all-targets -- -D warnings

fmt:
    cargo fmt

check:
    nix flake check

# Kani proofs (the `proofs` modules behind #[cfg(kani)]), with Kani from the
# dev shell. Arguments go to `cargo kani`, for example `just kani --harness
# validate`. A proof that grows too big can take all the memory, and Kani has
# no limit of its own, so with a systemd user session it runs in a scope
# capped at KANI_MEMORY (8G).
kani *args:
    #!/usr/bin/env bash
    set -euo pipefail
    kani=(cargo kani --lib -Z stubbing -Z unstable-options --harness-timeout 5m --output-format terse {{args}})
    if systemctl --user is-system-running --quiet 2>/dev/null || [ "$(systemctl --user is-system-running 2>/dev/null)" = degraded ]; then
        exec systemd-run --user --scope --quiet -p MemoryMax="${KANI_MEMORY:-8G}" -p MemorySwapMax=0 "${kani[@]}"
    fi
    echo "no systemd user session: running Kani without a memory limit" >&2
    exec "${kani[@]}"

# Runs the targets in fuzz/ (all of them, or those given) side by side, each
# for FUZZ_SECONDS (60), for example `FUZZ_SECONDS=600 just fuzz script btf`.
# New inputs are kept in fuzz/corpus, so the next run continues from there. An
# input that fails is saved in fuzz/artifacts, and the log in fuzz/logs.
#
# cargo fuzz needs unstable compiler flags, which RUSTC_BOOTSTRAP allows with
# our pinned toolchain. With a systemd user session, all of this runs in a
# scope capped at FUZZ_MEMORY (8G).
# Coverage-guided fuzzing
fuzz *targets:
    #!/usr/bin/env bash
    set -euo pipefail
    export RUSTC_BOOTSTRAP=1
    targets=({{targets}})
    if [ ${#targets[@]} = 0 ]; then
        mapfile -t targets < <(cargo fuzz list)
    fi
    cargo fuzz build
    SCRY_FUZZ_SEEDS="$PWD/fuzz/seeds" cargo test --quiet --lib writes_seeds
    mkdir -p fuzz/logs
    cap=()
    if systemctl --user is-system-running --quiet 2>/dev/null || [ "$(systemctl --user is-system-running 2>/dev/null)" = degraded ]; then
        cap=(systemd-run --user --scope --quiet -p MemoryMax="${FUZZ_MEMORY:-8G}" -p MemorySwapMax=0)
    else
        echo "no systemd user session: fuzzing without a memory limit for all targets together" >&2
    fi
    # At most 10 at once, and no more than half of the CPUs.
    jobs=$(( $(nproc) / 2 ))
    jobs=$(( jobs < 1 ? 1 : jobs > 10 ? 10 : jobs ))
    printf '%s\n' "${targets[@]}" | "${cap[@]}" xargs -P "$jobs" -I{} just _fuzz-one {} "${FUZZ_SECONDS:-60}"

_fuzz-one target seconds:
    #!/usr/bin/env bash
    set -euo pipefail
    target={{target}}
    mkdir -p "fuzz/corpus/$target" "fuzz/artifacts/$target"
    options=(-max_total_time={{seconds}} -timeout=10 -rss_limit_mb=700 -artifact_prefix="fuzz/artifacts/$target/")
    if [ -f "fuzz/$target.dict" ]; then options+=(-dict="fuzz/$target.dict"); fi
    if "fuzz/target/$(uname -m)-unknown-linux-gnu/release/$target" \
        "fuzz/corpus/$target" "fuzz/seeds/$target" "${options[@]}" > "fuzz/logs/$target" 2>&1; then
        echo "$target: $(grep DONE "fuzz/logs/$target" | tr '\t' ' ')"
    else
        echo "$target FAILED (fuzz/logs/$target):"
        grep -m1 -A1 -E 'panicked at|ERROR:' "fuzz/logs/$target" | cut -c1-300 || true
        grep 'Test unit written' "fuzz/logs/$target" || true
        exit 1
    fi

static:
    nix build .#static

static-tests:
    nix build .#static-tests -o result-tests

# Cross-build for arm64 (from x86_64 only)
static-aarch64:
    nix build .#static-aarch64 -o result-aarch64

static-tests-aarch64:
    nix build .#static-tests-aarch64 -o result-tests-aarch64

# The suffix of the nix outputs for the VM's architecture: empty when it
# matches this machine, else -aarch64.
_suffix vm:
    #!/bin/sh
    arch=$(limactl list --format '{{{{.Arch}}' scry-{{vm}})
    if [ "$arch" != "$(uname -m)" ]; then echo "-$arch"; fi

# Create a test VM from lima/<vm>.yaml (doesn't boot it)
# Creates and starts a VM. Its first boot installs the pinned kernel (see
# lima/), so it boots again to run on it.
vm-create vm=default_vm:
    limactl create --tty=false --name=scry-{{vm}} lima/{{vm}}.yaml
    limactl start --tty=false scry-{{vm}}
    limactl stop scry-{{vm}}
    limactl start --tty=false scry-{{vm}}
    limactl shell scry-{{vm}} uname -r

vm-start vm=default_vm:
    limactl start --tty=false scry-{{vm}}

vm-stop vm=default_vm:
    limactl stop scry-{{vm}}

vm-delete vm=default_vm:
    limactl delete --force scry-{{vm}}

vm-shell vm=default_vm:
    limactl shell --workdir /tmp scry-{{vm}}

# Show the VM's kernel, architecture and whether it has BTF
vm-info vm=default_vm:
    limactl shell --workdir /tmp scry-{{vm}} sh -c 'uname -mr; ls -l /sys/kernel/btf/vmlinux'

default_script := "tracepoint:raw_syscalls:sys_enter /pid != 0/ { @[comm] = count(); }"

# Build the static binary, copy it into the VM and run a script there as root,
# for example: just vm-run ubuntu-26 10s 'tracepoint:sched:sched_switch { @[comm] = count(); }'
# The old copy is removed first: it is read-only, like everything in the nix
# store, and scp (used when the VM has no rsync) can't overwrite it.
vm-run vm=default_vm duration="5s" script=default_script *flags="": static
    limactl shell --workdir /tmp scry-{{vm}} rm -f /tmp/scry
    limactl copy result/bin/scry scry-{{vm}}:/tmp/scry
    limactl shell --workdir /tmp scry-{{vm}} sudo /tmp/scry run --duration {{duration}} {{flags}} -e {{quote(script)}}

# Run a script from examples/ in the VM as root, for example:
# just vm-example ubuntu-26 opens 10s
vm-example vm=default_vm name="syscalls-by-process" duration="10s" *flags="": static
    limactl shell --workdir /tmp scry-{{vm}} rm -f /tmp/scry /tmp/scry-example.scry
    limactl copy result/bin/scry scry-{{vm}}:/tmp/scry
    limactl copy examples/{{name}}.scry scry-{{vm}}:/tmp/scry-example.scry
    limactl shell --workdir /tmp scry-{{vm}} sudo /tmp/scry run --duration {{duration}} {{flags}} /tmp/scry-example.scry

# Build the static test binary for the VM's architecture, copy it into the VM
# and run the #[ignore] root tests
vm-test vm=default_vm *filters="":
    #!/bin/sh
    set -e
    suffix=$(just _suffix {{vm}})
    nix build .#static-tests$suffix -o result-tests$suffix
    limactl shell --workdir /tmp scry-{{vm}} rm -f /tmp/scry-tests
    limactl copy result-tests$suffix/bin/scry-tests scry-{{vm}}:/tmp/scry-tests
    limactl shell --workdir /tmp scry-{{vm}} sudo /tmp/scry-tests --ignored --test-threads=1 {{filters}}

# Integration tests against the VM (tests/integration): the language,
# probes and commands run on the VM, and remote mode from here over SSH.
# The arguments go to the test harness, for example `just itest ubuntu-26
# pair`, `just itest ubuntu-26 remote::` or `just itest ubuntu-26 --list`.
# For an arm64 VM, the copy for the VM is cross-built with nix.
itest vm=default_vm *args="":
    #!/bin/sh
    set -e
    suffix=$(just _suffix {{vm}})
    if [ -n "$suffix" ]; then
        nix build .#static$suffix -o result$suffix
        export SCRY_VM_BIN="$PWD/result$suffix/bin/scry"
    fi
    SCRY_VM={{vm}} cargo test --release --target "$(uname -m)-unknown-linux-musl" \
        --test integration -- --ignored --test-threads=1 {{args}}

# The instrumented scry covers what runs on the VM and over SSH. x86_64 VMs
# only. Prints a summary and writes HTML to target/llvm-cov/integration.
# Integration test coverage: takes the same arguments as itest
itest-coverage vm=default_vm *args="":
    #!/bin/sh
    target="$(uname -m)-unknown-linux-musl"
    cargo llvm-cov clean --workspace || exit
    just _itest-profiles {{vm}} {{args}}
    status=$?
    cargo llvm-cov report --release --target "$target" --summary-only || exit
    cargo llvm-cov report --release --target "$target" --html --output-dir target/llvm-cov/integration || exit
    echo "HTML report: target/llvm-cov/integration/html/index.html"
    exit $status

# The unit tests are built the way the integration tests are, release for
# musl, so that one report covers both. Prints a summary and writes HTML to
# target/llvm-cov/all.
# Unit and integration test coverage in one report
coverage-all vm=default_vm *args="":
    #!/bin/sh
    target="$(uname -m)-unknown-linux-musl"
    cargo llvm-cov clean --workspace || exit
    cargo llvm-cov --no-report --release --target "$target"
    status=$?
    just _itest-profiles {{vm}} {{args}} || status=$?
    cargo llvm-cov report --release --target "$target" --summary-only || exit
    cargo llvm-cov report --release --target "$target" --html --output-dir target/llvm-cov/all || exit
    echo "HTML report: target/llvm-cov/all/html/index.html"
    exit $status

# Runs the integration tests under cargo llvm-cov, without a report, then
# fetches the profiles scry wrote on the VM into target/llvm-cov-target and
# removes them there, even when tests fail. Exits as the tests did.
_itest-profiles vm *args="":
    #!/bin/sh
    set -e
    if [ -n "$(just _suffix {{vm}})" ]; then
        echo "coverage needs a VM of this machine's architecture" >&2
        exit 1
    fi
    target="$(uname -m)-unknown-linux-musl"
    dir=$(limactl list --format '{{{{.Dir}}' scry-{{vm}})
    vm="ssh -F $dir/ssh.config lima-scry-{{vm}}"
    status=0
    SCRY_VM={{vm}} cargo llvm-cov --no-report --release --target "$target" \
        --test integration -- --ignored --test-threads=1 {{args}} || status=$?
    profiles=target/llvm-cov-target/vm-profiles.tar
    $vm 'cd /var/tmp/scry-coverage 2>/dev/null && ls *.profraw > /dev/null 2>&1 &&
        sudo tar -cf - --transform "s/^/vm-/" *.profraw; sudo rm -rf /var/tmp/scry-coverage' > "$profiles"
    if [ -s "$profiles" ]; then tar -xf "$profiles" -C target/llvm-cov-target; fi
    rm -f "$profiles"
    exit $status
