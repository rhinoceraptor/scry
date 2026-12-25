# Integration tests

These run scry against the Lima test VMs in `lima/`, as root inside the
VM, never on this machine. Each test also checks that scry left nothing
behind on the VM: no process, no loaded program, no temp copy, nothing
pinned.

```sh
just itest ubuntu-26                 # everything, stopping at the first failure
just itest ubuntu-26 -k              # everything, whatever fails
just itest ubuntu-26 pair stacks     # tests whose names contain "pair" or "stacks"
just itest ubuntu-26 --suite remote  # one suite
just itest ubuntu-26 --list          # list the tests
```

`just itest` runs `nu tests/integration/run.nu`; `--no-build` skips the
nix build of the static binaries.

The VM must exist and be running (`just vm-create NAME`, `just vm-start
NAME`): `ubuntu-22` (kernel 5.15), `ubuntu-24` (6.8), `ubuntu-26` (7.0) or
`ubuntu-26-arm64`. Run one VM at a time, stopping the others
(`just vm-stop NAME`). For a VM of another architecture, such as `ubuntu-26-arm64`, the
runner cross-builds the binary it copies in. The remote suite runs this
machine's binary over SSH, and scry sends itself to the host, so most of
it is skipped there; instead it checks that scry refuses a host of
another architecture. The arm64 VM is emulated and slow: write and debug
tests against an x86_64 VM first.

## Suites

| Suite | What it covers | How it runs |
|---|---|---|
| `language` | aggregates, map values, tuples, conditionals, loops, operators, strings, indexes, builtins, comments, `BEGIN`/`END`/`interval`, casts, `printf` formatting | on the VM, `--json` |
| `probes` | tracepoints, kprobes, fentry/fexit, uprobes, USDT, profile, stacks, `ntop()`, pairs (keys on each side, handlers, kept pointers, losses), every example | on the VM, `--json` |
| `commands` | `check`, `--approved`, `probes`, `doctor`, errors, limits, how runs stop, `-c`, `-p`, self-exclusion, escaping | on the VM |
| `remote` | delivery and its fallbacks, root, the run log, Ctrl-C, `kill -9`, lost and quiet links | from here over SSH |

## Writing a test

A suite is a module in `suites/` whose `tests` command gives a list of
`{name, run}` records, where `run` is a closure taking the context (see
`lib/scry.nu`). A test fails by raising an error, which is what the
assertions in `lib/expect.nu` do, and is skipped by `expect skip REASON`.

Most tests trace a workload started with `-c`, so only it is traced and
counts are exact:

```nu
{name: "sums reads", run: { |ctx|
    let run = trace $ctx 'tracepoint:syscalls:sys_enter_read /args.count == 777/ { @s = sum(args.count); }' -c "dd if=/dev/zero of=/dev/null bs=777 count=2"
    expect ok $run
    expect equal (entries $run "@s") [{key: [], sum: 1554}]
}}
```

`trace` gives the run's JSON messages sorted out: `printed`, `maps` (by
name), `pairs`, `finished`, `errors` and `warnings`.

A plain `-c` command (no quotes, `$`, `;` or other shell syntax) runs
directly and is the traced process. One with shell syntax runs under
`sh -c`, and dash forks the programs it starts, so they aren't traced:
prefix the last one with `exec` if it is the one to trace.

Quote numbers and durations given as arguments (`--duration "1s"`), or
nushell passes them as typed values.

A test that changes the VM records how to undo the change first, with
`vm will-undo $ctx.vm 'shell code run as root'`. The log of undo steps is
kept on the VM and replayed after each test and at the start of each run,
so an interrupted run is put right by the next.
