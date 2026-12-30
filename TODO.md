# Open work

Choose by production impact. The list is unordered. Keep the [hard constraints](AGENTS.md#hard-constraints)
in mind when evaluating new features. Destructive actions, shell execution from
scripts and arbitrary file reads are out of scope.

## Language features

Gaps against bpftrace 0.27.1, roughly in order of cost. Add only cheap, clear aliases (the probe short names and the map-call spellings below), and keep scry's own `for $i in`, `self->` and the rest: no `while`, `unroll`, `++`/`--` or scratch `let`. New helpers go into the `BpfHelperFunction` allowlist.

Left out on purpose: `system`, `signal`, `override` and `write_user` (observe only); `kfunc::`/`helper::` calls and `kprobe:0xADDR` (would bypass the allowlist); `cat()` and `skboutput()` (file access); `#include`, C definitions and `.bpf.c` imports (types come from BTF); `config = {}` blocks (limits stay CLI flags covered by `--approved`); `comptime`, `typeof`, `static_assert` and `test:`/`bench:` probes (not needed for incidents); `watchpoint` and `dw_ustack` (need debug registers or DWARF).

## Probes and stacks
- [ ] `interval` (and maybe `BEGIN`/`END`) as perf-event programs in the kernel, if userspace timing proves limiting.
- [ ] Follow child processes with `-p` and `-c` (perhaps opt-in), tracking descendants from `sched_process_fork`. Now `scry flamegraph -c 'make'` samples only the shell.
- [ ] Name JIT frames (Java, Node) from `/tmp/perf-PID.map`.
- [ ] Off-CPU flame graphs: time blocked, by stack, from `sched_switch`.

## Remote and hosts

- [ ] Handle large map snapshots and verbose probe listings without exceeding the [4 MiB frame limit](src/protocol/wire.rs). The [agent](src/remote/agent.rs) writes a whole reply per frame. Bound queued bytes as well as reply count and cover slow readers.
- [ ] [Several hosts](docs/remote.md#several-hosts): add up maps across hosts (counts, sums and histograms at least), since each host's are printed apart now.
- [ ] Several hosts: `check` and `--approved` for a whole set of hosts, which are refused together now.
- [ ] Several hosts: read the list from a file, and start tracing on every host at the same moment rather than as each one is ready.
- [ ] Sending to a different architecture (would need both builds, perhaps embedded or fetched).
- [ ] Kubernetes nodes, and hosts without `sshd`.
- [ ] Shortcuts such as `gcp://`.
- [ ] Remote `doctor` without root or any sudo, to explain what's missing (the preflight refuses now).

## Editors

- [ ] A TextMate grammar (VS Code, Sublime, `bat`, Shiki), and later GitHub Linguist, which needs the language in a few hundred repositories.
- [ ] A language server: diagnostics as you type from the checker, and probe completion and argument types from the host's BTF and tracefs. Decide what it can check without root, and whether it belongs in the main binary.

## Quality and release

- [ ] CI: run `nix flake check` on every push, and the VM tests where a runner allows KVM.
- [ ] Kernel matrix: VM tests on 5.8 itself (the oldest supported; the oldest test VM is 5.15) and on a 16 KiB page arm64 kernel.
- [ ] Integration tests of remote mode on arm64, which need an arm64 machine to run from.
- [ ] Mutation testing with `cargo-mutants` on `codegen::validate`, `output` and protocol decoding, to find changes no test notices.
- [ ] Measure probe overhead (per event, per map update, per ring buffer record) to ground the busy-probe warnings and docs.
- [ ] Make `just vm-run` and `just vm-example` select the guest architecture as `just vm-test` does. Both currently copy the native binary even for an emulated arm64 guest.
- [ ] Publish checksummed static binaries for both architectures. Keep the package version in `Cargo.toml`, which `--version` shows and [Hello](src/protocol/mod.rs) checks, in sync with the release. From then on, bump it for every protocol change.

## Rewrite

Cleanups that keep behavior the same unless they are listed as fixes or message changes. Do them in this order, in separate commits, and move code between files last.

### Fixes

- [ ] Unroll every pass of a loop that has both a `continue` and a `break`, `return` or `exit()`. Now `always_exits`, `always_ends` and `always_stops` ignore the `continue`, so only the first pass is generated.
- [ ] Refuse replies from an agent whose histogram buckets can't exist. An index that is too large panics in `output`, or draws an endless histogram.

### Messages

- [ ] Say that `printa()`, `zero()`, `trunc()` and `normalize()` give no value, rather than that they are unknown functions.
- [ ] Generate the list of builtins in the "unknown name" note from the tables. It lacks `username` and `cpid`.

### Types

- [ ] Walk statements directly in `visit_exprs`, `map_exprs` and `for_each_expr`, without cloning them or making up a `TypedBlock`.
- [ ] Add constructors to `TypedExpr` in place of the `int` and `binary` closures in `types/places.rs`.
- [ ] Tell kinds of probes apart with an enum in `path()` and `socket_cookie()`, not by the start of a label.
- [ ] Save, restore and merge the state of variables around loops and `if`s with one type.
- [ ] Move function calls out of `Checker::expr` into a method of their own, which isn't inlined.
- [ ] Remove `LATER_BUILTINS`, which is empty.

### Codegen

- [ ] Put the layout of the errors map in one type. The index of a pair's counter is calculated in two places.
- [ ] Split `compile_in`: plan the maps and the scratch space in functions of their own, and take the options as a struct.

### Runtime, output and remote

- [ ] Match on one enum for how a map is stored in `runtime/maps.rs`, and return a named result from `lookup`.
- [ ] Split `load` into loading one program and attaching one probe, and `run_command` into its phases.
- [ ] Move `format_bytes` out of `runtime`, so that `output` doesn't depend on it.
- [ ] Share the thread that stops on drop between `StopWatcher` and `LinkKeeper`, and the discarding of pending signals between `serve` and `call`.

### Files

- [ ] Move the root tests out of `runtime.rs`, and loading and attaching into a submodule.
- [ ] Split `codegen/lower.rs` and `types/mod.rs` by feature.

## Longer-term ideas

- [ ] Exemplars: keep the stack and arguments of the slowest events per histogram bucket.
- [ ] A richer userspace stage with floats, joins and percentiles.
- [ ] Export to Arrow/Parquet, Perfetto or OpenTelemetry.
