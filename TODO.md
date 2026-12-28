# Open work

Choose by production impact. The list is unordered. Keep the [hard constraints](AGENTS.md#hard-constraints)
in mind when evaluating new features. Destructive actions, shell execution from
scripts and arbitrary file reads are out of scope.

## Language features

Gaps against bpftrace 0.27.1, roughly in order of cost. Add only cheap, clear aliases (the probe short names and the map-call spellings below), and keep scry's own `for $i in`, `self->` and the rest: no `while`, `unroll`, `++`/`--` or scratch `let`. New helpers go into the `BpfHelperFunction` allowlist.

Small items, no new runtime machinery:
- [x] Probe short names `k kr f fr t rt u ur U p i s h it`, normalized after the lexer's `probe_spec` so `check` shows canonical names.
- [x] `has_key(@m, k...)` and `delete(@m, k...)`, desugared in the parser to `has_key(@m[k])` and `delete(@m[k])`.
- [x] `continue` in `for`: jump to the step label, return 0 from a `bpf_loop` callback, or go to the next unrolled pass. Treat it like `break` for variable flow.
- [x] `return` to leave a probe block (jump to the epilogue, or stop evaluating a userspace block), reusing the reachability checks for `exit()` and `break`.
- [x] Compound bit operators `<<= >>= &= |= ^=`.
- [x] Literals: `true`/`false`, `1_000` separators, duration suffixes `ns us ms s m h d` (as nanoseconds), and `\xNN`/`\0NN` string escapes.
- [x] Positional parameters in probe names, such as `uprobe:$1:malloc`, substituted before probe resolution.
- [x] Builtins `rand` (helper 7), `numaid` (42), `jiffies` (118), `ncpus` (possible CPUs, from the target), `cpid` (the `-c` child's PID, patched in like `-p`), `pcomm`, `leader_comm`, `leader_tid` (`curtask` BTF reads) and `pid(curr_ns)`/`tid(curr_ns)`.
- [x] Integer utilities: `bswap`, `sizeof` and `offsetof` (BTF constants), `is_err`, `container_of(ptr, struct X, field)` and `pton("1.2.3.4")`.
- [x] `print(value)` for a scalar, string or tuple, as one ring-buffer event with an implicit format.
- [x] `printf` `%rx` and `%rh` buffer formats, and `%s` of an enum printing its name from BTF.

Values shown as text, symbols and addresses:
- [ ] `ksym(addr)`, resolved on the host from kallsyms with the kernel-frame symbolizer.
- [ ] `kaddr("sym")`, a kallsyms constant at check time (a new `Target` method).
- [ ] `uaddr("sym")` in uprobe and usdt blocks. Refuse it for PIE binaries unless the run is pinned to one process.
- [ ] `reg("name")` in kprobe and uprobe blocks, with register names kept in `arch.rs`.
- [ ] `strerror(n)`, `signal_name(n)` and `macaddr(buf)`, as new `Formatted` variants with tables on the host.
- [ ] `cgroup_path(id)` (resolved on the host from `/sys/fs/cgroup` inodes) and `cgroupid("/path")` (a constant from `stat` at check time).
- [ ] `kstack(N)`/`ustack(N)` frame limits, and `kstack(perf)`/`kstack(raw)` output modes.
- [ ] `kptr(p)`/`uptr(p)` to choose the address space for `str()`, `buf()` and `->`, such as reading a user pointer from a syscall kprobe.

Strings:
- [ ] `strlen`, `strcontains`, `strstr`, `memcmp` and `str_concat`, as bounded byte loops (unrolled, or `bpf_loop` where available) refused over a size cap, as string compares are now.
- [ ] `path(struct path *)` with `bpf_d_path` (helper 147, 5.10). The kernel allows it only in fentry, fexit and LSM programs on its allowlisted functions, so check the probe kind and explain verifier rejections.

Probe kinds:
- [ ] `kprobe:MODULE:FUNC`, checking the module with `Target::function_module`.
- [ ] `kprobe:FUNC+OFFSET`, `uprobe:BIN:FUNC+OFFSET` and `uprobe:BIN:0xADDR`. Check the offset is within the symbol, require a multiple of 4 on aarch64, and refuse `args` at an offset.
- [ ] `software:EVENT[:N]` (cpu-clock, page-faults, context-switches and the rest) on the `profile` path, with a default period per event and a busy-probe warning for `:1`.
- [ ] `hardware:EVENT[:N]` the same way. Most VMs lack a PMU, so report it clearly and skip VM tests there.
- [ ] `rawtracepoint:NAME` as BTF-typed `tp_btf`, with argument types from `btf_trace_NAME`, module tracepoints through the raw `bpf(2)` path, and listing in `scry probes`.
- [ ] `iter:task`, `iter:task_file` and `iter:task_vma` (5.12) as BPF iterators, read until EOF without pinning. Output goes through the ring buffer, the block runs once after `BEGIN`, and normal caps apply.

Bigger items:
- [ ] Map iteration, `for ($k, $v) in @map { }`, with multi-key maps destructuring or binding a tuple (decide and document). Do userspace blocks first, over the merged snapshot. In kernel probes use `bpf_for_each_map_elem` (helper 164, 5.13) via the `bpf_loop` callback code: assigned-value maps only, no per-CPU aggregates, no writes to the iterated map other than deleting the current key, and the map size counts against the loop budget.
- [ ] Map declarations, `let @name = hash(N) | lruhash(N) | percpuhash(N) | percpulruhash(N);`. N overrides `--map-entries` for that map but still counts against `--max-map-memory`, and `check` shows each size. LRU eviction is silent in the kernel, so flag an LRU map that reached capacity as "may have evicted entries" in text and JSON. Percpu kinds hold aggregates only. Refuse for `self->` maps and pairs.
- [ ] Macros, `macro name($x, e, @m) { ...; last_expr }`, expanded by the parser like `filter`. Parameters follow bpftrace (`$x` by reference, bare name as expression, `@m` a map). Rename locals per expansion, declare above use (so no recursion), count against the filter token budget and nesting cap, and point diagnostics at both the use and the macro.
- [ ] `import "file.scry";` for probesets, filters, pairs, macros, map declarations and blocks. Resolve on the client into one bundle so remote mode is unchanged, with the 1 MiB cap on the total. Paths are relative to the importing file. Refuse world-writable directories, cycles and duplicates, and never import C headers. First add a file id to `Span`, in its own commit, which changes JSON and bumps `protocol::VERSION`.

Lower priority:
- [ ] `getopt("name", default)` for named arguments after `--`, in the plan hash.
- [ ] `tseries(x, interval, n)`, an aggregate of per-CPU buckets indexed by time, shown as a series.
- [ ] `stats` field access (`.count`, `.avg`, `.total`) in userspace blocks.
- [ ] `errorf()`/`warnf()` at run time, printed to stderr as diagnostics.
- [ ] `socket_cookie(sk)` (helper 46), after checking it is allowed in kprobe and fentry programs on 5.8.
- [ ] `fentry:bpf:PROG` to trace other BPF programs.

Left out on purpose: `system`, `signal`, `override` and `write_user` (observe only); `kfunc::`/`helper::` calls and `kprobe:0xADDR` (would bypass the allowlist); `cat()` and `skboutput()` (file access); `#include`, C definitions and `.bpf.c` imports (types come from BTF); `config = {}` blocks (limits stay CLI flags covered by `--approved`); `comptime`, `typeof`, `static_assert` and `test:`/`bench:` probes (not needed for incidents); `watchpoint` and `dw_ustack` (need debug registers or DWARF).

## Probes and stacks
- [ ] `interval` (and maybe `BEGIN`/`END`) as perf-event programs in the kernel, if userspace timing proves limiting.
- [ ] Follow child processes with `-p` and `-c` (perhaps opt-in), tracking descendants from `sched_process_fork`. Now `scry flamegraph -c 'make'` samples only the shell.
- [ ] Name JIT frames (Java, Node) from `/tmp/perf-PID.map`.
- [ ] Off-CPU flame graphs: time blocked, by stack, from `sched_switch`.

## Remote and hosts

- [ ] Handle large map snapshots and verbose probe listings without exceeding the [4 MiB frame limit](src/protocol/wire.rs). The [agent](src/remote/agent.rs) writes a whole reply per frame. Bound queued bytes as well as reply count and cover slow readers.
- [ ] Several hosts at once.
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
- [ ] Publish checksummed static binaries for both architectures. Keep the package version shown by `--version` in sync with the release and include it in [Hello](src/protocol/mod.rs) alongside the wire protocol version.

## Longer-term ideas

- [ ] Exemplars: keep the stack and arguments of the slowest events per histogram bucket.
- [ ] A richer userspace stage with floats, joins and percentiles.
- [ ] Export to Arrow/Parquet, Perfetto or OpenTelemetry.
