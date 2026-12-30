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
- [ ] Split the largest files: root tests out of `runtime.rs`, and `codegen/lower.rs` and `types/mod.rs` by feature.
- [ ] Make `just vm-run` and `just vm-example` select the guest architecture as `just vm-test` does. Both currently copy the native binary even for an emulated arm64 guest.
- [ ] Publish checksummed static binaries for both architectures. Keep the package version in `Cargo.toml`, which `--version` shows and [Hello](src/protocol/mod.rs) checks, in sync with the release. From then on, bump it for every protocol change.

## Longer-term ideas

- [ ] Exemplars: keep the stack and arguments of the slowest events per histogram bucket.
- [ ] A richer userspace stage with floats, joins and percentiles.
- [ ] Export to Arrow/Parquet, Perfetto or OpenTelemetry.
