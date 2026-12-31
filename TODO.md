# Open work

Choose by production impact. The list is unordered. Keep the [hard constraints](AGENTS.md#hard-constraints)
in mind when evaluating new features. Destructive actions, shell execution from
scripts and arbitrary file reads are out of scope.

## Language features

Gaps against bpftrace 0.27.1, roughly in order of cost. Add only cheap, clear aliases (the probe short names and the map-call spellings below), and keep scry's own `for $i in`, `self->` and the rest: no `while`, `unroll`, `++`/`--` or scratch `let`. New helpers go into the `BpfHelperFunction` allowlist.

Left out on purpose: `system`, `signal`, `override` and `write_user` (observe only); `kfunc::`/`helper::` calls and `kprobe:0xADDR` (would bypass the allowlist); `cat()` and `skboutput()` (file access); `#include`, C definitions and `.bpf.c` imports (types come from BTF); `config = {}` blocks (limits stay CLI flags covered by `--approved`); `comptime`, `typeof`, `static_assert` and `test:`/`bench:` probes (not needed for incidents); `watchpoint` and `dw_ustack` (need debug registers or DWARF).

## Safety

- [ ] Limit the CPU time that probes use on the host. Now a script on a hot path only gets the busy-probe warning. The kernel can count each program's run time (`BPF_ENABLE_STATS`, Linux 5.8), so show it with the results, and stop a run that goes over a limit. Counting has a cost of its own, so measure that first.

## Probes and stacks
- [ ] `interval` (and maybe `BEGIN`/`END`) as perf-event programs in the kernel, if userspace timing proves limiting.
- [ ] Follow child processes with `-p` and `-c` (perhaps opt-in), tracking descendants from `sched_process_fork`. Now `scry flamegraph -c 'make'` samples only the shell.
- [ ] Name JIT frames (Java, Node) from `/tmp/perf-PID.map`.
- [ ] Off-CPU flame graphs: time blocked, by stack, from `sched_switch`.
- [ ] Compare two runs, such as before and after a fix: differential flame graphs, and histograms side by side.
- [ ] Limit a run to a service or container with a flag, such as `--cgroup PATH` or `--unit nginx.service`. `-p` takes one process, and filtering by `cgroup` means editing the script.

## Remote and hosts

- [ ] Handle large map snapshots and verbose probe listings without exceeding the [4 MiB frame limit](src/protocol/wire.rs). The [agent](src/remote/agent.rs) writes a whole reply per frame. Bound queued bytes as well as reply count and cover slow readers.
- [ ] [Several hosts](docs/remote.md#several-hosts): add up maps across hosts (counts, sums and histograms at least), since each host's are printed apart now.
- [ ] Several hosts: `check` and `--approved` for a whole set of hosts, which are refused together now.
- [ ] Several hosts: read the list from a file, and start tracing on every host at the same moment rather than as each one is ready.
- [ ] Compress the binary when sending it. gzip more than halves it, and Python on the host can unpack it. The `sh` bootstrap would need `gzip` there, or to get it uncompressed.
- [ ] Kubernetes nodes, and hosts without `sshd`.
- [ ] Shortcuts such as `gcp://`.
- [ ] Remote `doctor` without root or any sudo, to explain what's missing (the preflight refuses now).

## Editors

- [ ] A TextMate grammar (VS Code, Sublime, `bat`, Shiki), and later GitHub Linguist, which needs the language in a few hundred repositories.
- [ ] A language server: diagnostics as you type from the checker, and probe completion and argument types from the host's BTF and tracefs. Decide what it can check without root, and whether it belongs in the main binary.

## Commands and output

- [ ] Document the `--json` messages in one place, for the scripts and AI agents that read them.
- [ ] `scry log`, to show past runs from the [run log](docs/remote.md#what-your-machine-records). Also limit the size of the file, which only grows now.
- [ ] Shell completions and a man page, generated from the clap definitions.
- [ ] Save the messages of a run to a file, to print or draw them again later without tracing again. The file would hold trace output, so treat it as untrusted when reading it.

## Quality and release

- [ ] CI: run `nix flake check` on every push, and the VM tests where a runner allows KVM.
- [ ] Kernel matrix: VM tests on 5.8 itself (the oldest supported; the oldest test VM is 5.15) and on a 16 KiB page arm64 kernel.
- [ ] Integration tests of remote mode on arm64, which need an arm64 machine to run from.
- [ ] Mutation testing with `cargo-mutants` on `codegen::validate`, `output` and protocol decoding, to find changes no test notices.
- [ ] Measure probe overhead (per event, per map update, per ring buffer record) to ground the busy-probe warnings and docs.
- [ ] Make `just vm-run` and `just vm-example` select the guest architecture as `just vm-test` does. Both currently copy the native binary even for an emulated arm64 guest.
- [ ] Publish checksummed static binaries for both architectures. Keep the package version in `Cargo.toml`, which `--version` shows and [Hello](src/protocol/mod.rs) checks, in sync with the release. From then on, bump it for every protocol change.
- [ ] If there are packages such as `.deb` files, include the scripts in [examples](examples/), so users have them as a local reference. They don't go into the binary: for now, most users build from source and have them.

## Longer-term ideas

- [ ] Exemplars: keep the stack and arguments of the slowest events per histogram bucket.
- [ ] A richer userspace stage with floats, joins and percentiles.
- [ ] Export to Arrow/Parquet, Perfetto or OpenTelemetry.
