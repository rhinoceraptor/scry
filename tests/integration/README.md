# Integration tests

These run scry against the Lima test VMs in `lima/`, as root inside the
VM, never on this machine. Each test also checks that scry left nothing
behind on the VM: no process, no loaded program, no temp copy, nothing
pinned.

They are an ordinary Cargo test target, `integration`. All of its tests are
`#[ignore]`d, so `cargo test` skips them. `just itest` runs them:

```sh
just itest ubuntu-26                    # everything
just itest ubuntu-26 pair stacks        # tests whose names contain "pair" or "stacks"
just itest ubuntu-26 remote::           # one suite
just itest ubuntu-26 --list             # list the tests
just itest ubuntu-26 time_limit --exact # one test (give its full path)
```

The arguments after the VM go to the test harness. `just itest` builds
scry for musl, since the copy on the VM and the one sent over SSH must be
static, and runs:

```sh
SCRY_VM=ubuntu-26 cargo test --release --target x86_64-unknown-linux-musl \
    --test integration -- --ignored --test-threads=1
```

`SCRY_VM` names the VM (default `ubuntu-26`). The VM must exist and be
running (`just vm-create NAME`, `just vm-start NAME`): `ubuntu-22` (kernel
5.15), `ubuntu-24` (6.8), `ubuntu-26` (7.0) or `ubuntu-26-arm64`. Run one
VM at a time, stopping the others (`just vm-stop NAME`).

For a VM of another architecture, such as `ubuntu-26-arm64`, `just itest`
cross-builds the copy for the VM with nix and passes it in `SCRY_VM_BIN`.
The remote suite runs this machine's binary over SSH, and scry sends
itself to the host, so most of it is skipped there; instead it checks that
scry refuses a host of another architecture. The arm64 VM is emulated and
slow: write and debug tests against an x86_64 VM first.

## Coverage

`just itest-coverage ubuntu-26` runs the same tests, with the same arguments,
under `cargo llvm-cov`. It prints a summary, and writes HTML to
`target/llvm-cov/integration`. `just coverage-all ubuntu-26` adds the unit
tests to the same report, in `target/llvm-cov/all`. The musl build of scry is
instrumented, both for the copy on the VM and for the one that sends itself
over SSH. The report therefore covers what ran on the VM as well as on this
machine.

On this machine, scry writes its profiles to the path that `cargo llvm-cov`
sets in `LLVM_PROFILE_FILE`. If that variable is set, each test also adds
`LLVM_PROFILE_FILE` to `/etc/environment` on the VM, and removes it
afterwards. sudo and SSH logins read that file, so it affects both `ctx.on`
and the remote copy. Every scry on the VM merges its profile into one file in
`/var/tmp/scry-coverage`. The recipe fetches that file and then removes the
directory, even if tests fail. A scry that is killed with `kill -9` writes no
profile.

It needs a VM of this machine's architecture, since the cross-built copy
for another isn't instrumented.

## Suites

| Suite | What it covers | How it runs |
|---|---|---|
| `kills` | scry killed with SIGKILL at random moments while loading, attaching, running and detaching. It does this for many kprobes, many tracepoints, `fentry`, uprobes, events and pairs, and `-c`. `SCRY_KILLS` (default 8) sets the number of kills for each kind, and `SCRY_KILL_SEED` the moments | on the VM |
| `language` | aggregates, map values, tuples, conditionals, loops, operators, strings, indexes, builtins, comments, `BEGIN`/`END`/`interval`, casts, `printf` formatting | on the VM, `--json` |
| `probes` | tracepoints, kprobes, fentry/fexit, uprobes, USDT, profile, stacks, `ntop()`, pairs (keys on each side, handlers, kept pointers, losses), every example | on the VM, `--json` |
| `commands` | `check`, `--approved`, `probes`, `doctor`, errors, limits, how runs stop, `-c`, `-p`, self-exclusion, escaping | on the VM |
| `remote` | delivery and its fallbacks, root, the run log, Ctrl-C, `kill -9`, lost and quiet links | from here over SSH |

The shared code is in `support/`: the VM (`lima.rs`), a parsed `--json`
run (`trace.rs`) and local background processes (`job.rs`).
`blocking-ssh.sh` is an `--ssh-command` the remote suite uses to run the
bootstrap under a seccomp filter.

## Writing a test

Each test is a `#[test]` with `#[ignore = "needs a test VM"]` that starts
with `setup()`. That waits for any other test to finish, since they share
the VM, and gives the context: the VM (`ctx.vm`), scry on the VM
(`ctx.on([...])`, an `assert_cmd::Command`), scry on this machine over
SSH (`ctx.remote("run")`), and `ctx.trace(script)` for a run with
`--json`. When the fixture is dropped, it undoes the test's changes to the
VM and fails the test if scry left anything there.

Most tests trace a workload started with `-c`, so only it is traced and
counts are exact:

```rust
#[test]
#[ignore = "needs a test VM"]
fn sums_reads() {
    let ctx = setup();
    let run = ctx
        .trace("tracepoint:syscalls:sys_enter_read /args.count == 777/ { @s = sum(args.count); }")
        .command("dd if=/dev/zero of=/dev/null bs=777 count=2")
        .run();
    run.assert_ok();
    assert_eq!(run.entries("@s"), [json!({"key": [], "sum": 1554})]);
}
```

`trace` gives a `Trace`, which has what was `printed`, the entries of each map
as last reported (`entries`, `value`, `keys`, `count`), `pair`, `started`,
`finished`, `errors` and every message. `refused()` checks that the run failed
with one error, and returns it.

A plain `-c` command (no quotes, `$`, `;` or other shell syntax) runs
directly and is the traced process. One with shell syntax runs under
`sh -c`, and dash forks the programs it starts, so they aren't traced:
prefix the last one with `exec` if it is the one to trace.

A test that can't run on this VM, such as one needing a newer kernel,
calls `skip!("reason")`, which says so on stderr and returns.

A test that changes the VM first records how to undo the change, with
`ctx.vm.will_undo("shell code run as root")`. These steps are kept in a log on
the VM, and run after each test and at the start of each run. If a run is
interrupted, the next one therefore undoes its changes.
