# CLAUDE.md

## What this is

A bpftrace/DTrace-like dynamic tracer for Linux, written in Rust. It reads an awk-like script from an argument, a file or stdin, compiles it to eBPF, loads and attaches it, then aggregates and prints the results.

**Goal:** safe, zero-install production tracing for a human. The main user is an engineer in the middle of an incident, on a host with no tracing tools installed, where changes are restricted. They point the tool at a host over SSH, ask a question, get an answer, and leave nothing behind.

When two designs compete, prefer the one that is safer on a struggling production host, then the one that is quicker to use under pressure.

It ships as **one static binary with no runtime dependencies**: no LLVM, libbpf, libclang, kernel headers or shared libraries.

The project has no name yet. This file uses `TOOL` as a placeholder.

**Status:** Milestones 0 to 5 are done, 6 is partly done, and the core of 7 (pairs) is done. See "Progress" at the end of this file.

## Hard constraints

- Never put LLVM, clang, libbpf, bcc, libelf, bpftool or bpftrace into the product, whether at build time, link time or runtime. The dev shell may include them for checking our work, for example `llvm-objdump` and `bpftool`. Prefer pure-Rust crates, and ask before adding any crate that links C.
- The release binary must be fully static (musl).
- **Observe only.** Never emit helpers that change system behavior, including `bpf_override_return`, `bpf_send_signal`, `bpf_send_signal_thread` and `bpf_probe_write_user`. Keep an allowlist of helpers in `codegen`, and test that nothing outside it can be emitted.
- **Always bounded.** Every run has caps on probes, map memory and output (`--max-events`). Users can raise a cap explicitly, but can't end up without one by accident. The time limit is the exception (changed 2026-12-23): there is none unless `--duration` is given, so a run lasts until Ctrl-C, `exit()` or another cap. A run with no probes, no intervals and no time limit stops right after `BEGIN`.
- **Leave nothing behind.** Never pin BPF objects. Probes must detach when the process exits, is killed or loses its connection.
- Aim for "bpftrace-like", not bpftrace-compatible. Don't add a feature only because bpftrace has it.
- ply is GPL-2.0. Read it for ideas, but don't copy or closely translate its code.

## Architecture

```
script -> lexer/parser -> AST -> type check (BTF, tracefs) -> IR
       -> eBPF instructions -> in-memory ELF -> aya::Ebpf::load(&bytes)
       -> attach -> read maps / ring buffer -> format and print
```

Start with a single crate. Suggested modules:

| Module | Job |
|---|---|
| `syntax` | Lexer, parser, AST, source spans |
| `types` | Type checking, kernel BTF lookup, tracepoint `format` parsing |
| `ir` | Small IR between the AST and bytecode |
| `codegen` | Instruction encoding, stack layout, helper calls |
| `elf` | In-memory ELF object for Aya |
| `runtime` | Load, attach, ring buffer polling, signals, limits, map reads. Emits messages and never prints |
| `protocol` | Versioned messages between `runtime` and `output` |
| `output` | Consumes messages: `printf` formatting, maps, histograms, JSON |
| `remote` | SSH transport, bootstrap, agent mode |

`syntax`, `types`, `ir` and `codegen` must work without root and without loading anything, so they can be unit tested.

`runtime` and `output` communicate only through `protocol`. Locally that is a function call or channel. Remotely it is the same messages over SSH. Keep this split from Milestone 1, because it is hard to add later.

### Decisions and why

- **Use `aya` (userspace) only.** `aya-ebpf` is compiled ahead of time by rustc and LLVM, so it can't compile user scripts at runtime.
- **Generate our own bytecode.** Naive codegen that spills values to the stack is fine. Don't write an optimizer or a clever register allocator without a measured need.
- **Hand Aya an in-memory ELF** built with the `object` crate. Aya's loader expects an ELF, and this keeps its map relocation and attach code. If it gets too awkward, the fallback is calling `bpf(2)` directly. Keep this behind the `elf`/`runtime` boundary so it can be swapped.
- **No CO-RE relocations.** We compile on the machine being traced, so read field offsets from `/sys/kernel/btf/vmlinux` and hardcode them.
- **No C headers or `#include`.** Kernel types come from BTF only.
- **Aggregate in the kernel** with per-CPU maps, and merge across CPUs in userspace.
- **`printf` formats in userspace.** The kernel side sends a format ID and raw arguments over a ring buffer.
- **The tool is MPL-2.0. Generated programs declare `"Dual MPL/GPL"`.** The kernel only allows GPL-only helpers, such as `bpf_probe_read_kernel` and the ring buffer helpers, when the program's `license` section holds one of the exact strings in `include/linux/license.h`. Plain `"MPL-2.0"` isn't on that list, but `"Dual MPL/GPL"` is, and it matches the tool's license. Document which string we embed and why. Dependencies must stay compatible with MPL-2.0, such as MIT or Apache-2.0. Never copy GPL code (for example ply) into the tree.

## Remote mode

```
TOOL run --host web1 -e '...'
  1. ssh: check architecture, kernel, BTF and privileges
  2. ssh: start a bootstrap, stream this binary to it, exec it as `--agent`
  3. the agent compiles, loads and attaches; script in on stdin, messages out on stdout
  4. the local side formats and prints
```

- **Run the system `ssh`.** Don't use an SSH library. The user's config, keys, jump hosts and cloud tunnels (GCP IAP, AWS Session Manager and similar, through `ProxyCommand`) then work without cloud-specific code.
- `--host NAME` takes anything `ssh` accepts. `--ssh-command '...'` supports wrappers such as `gcloud compute ssh`. Shortcuts like `gcp://` can come later.
- **Compile on the target**, using its own BTF, so the "no CO-RE" decision still holds.
- **Same architecture only for now.** Check `uname -m` before sending anything, and fail with a clear message.
- **The memfd holds this binary, not the BPF program.** Bytecode loads through `bpf(2)` from process memory.
- **Bootstrap:** a plain shell can't call `memfd_create`. Use Python 3.8+ (`os.memfd_create`, then `os.execve` on the fd). Otherwise fall back to a file in a private temp directory, deleted once the process starts.
- **sudo:** it closes inherited fds by default, so run the whole bootstrap under `sudo -n`. Never prompt for a password over the data stream.
- **Never request a PTY.** It can corrupt binary data.
- **Blocked memfd:** if `vm.memfd_noexec` prevents execution, fall back to the temp file automatically and print a notice naming the reason (decided 2026-12-23, as for missing Python). Never change the sysctl.
- **Don't hide.** Use a recognizable process name and document how delivery works. Security tools may flag memfd execution, and the answer is transparency, not evasion.
- **Disconnects:** the agent exits when stdin closes, and also when its time limit expires.
- **Feedback loops:** exclude the agent and its own `sshd` session by default. Say so in the output, and allow opting out.
- **Slow links:** drop and count events rather than blocking or buffering without limit.
- **Repeat queries:** use SSH `ControlMaster` so follow-ups skip the tunnel and login.

## Safety and agent use

| Command | Job |
|---|---|
| `check` | Compile against the target's types. Print the probes, estimated map memory, limits and script hash. Attach nothing |
| `run` | Run a script. `--approved HASH` refuses to run unless the script, target and limits match a `check` plan |
| `probes` | Search available probes and show their argument types |
| `doctor` | Report missing BTF, privileges, or kernel features |

- `check` must work on remote hosts too. It sends the binary there but loads no BPF programs. Say this clearly in the output.
- The hash check catches accidental changes. It doesn't prove that a human approved, because an agent can copy the hash. Real approval belongs in the agent's own permission prompt.
- `--json` gives machine-readable output with a schema version. Errors have stable codes.
- Warn about probes likely to fire very often, and suggest a filter or a narrower probe.
- Keep a local log of each run: time, user, host, script, limits and outcome. SSH tunnels may not record this themselves. Scripts and arguments can be sensitive, so create it readable by its owner only, and don't log trace output.
- **Trace output is untrusted.** Process names, paths and strings can contain terminal escape codes or text aimed at an AI agent. Escape control characters, keep traced values in their own JSON fields, and never let output influence approval of another run.
- Loading eBPF as root is still a production action. The docs should tell teams to get the tool approved ahead of time, and never present it as a way around change control.

## eBPF rules for codegen

- Null-check the result of every map lookup before using it.
- The stack is 512 bytes. Put strings and large keys in a per-CPU array used as scratch space.
- Zero all key and value bytes, padding included, before passing them to a helper.
- r1-r5 are clobbered by helper calls. r6-r9 are preserved. r10 is the read-only frame pointer.
- Save the context pointer from r1 into a callee-saved register at program entry.
- Read kernel memory with `bpf_probe_read_kernel` and user memory with `bpf_probe_read_user`. Never mix them up.
- Loops must be provably bounded.
- There is no floating point.
- Declare the license string `"Dual MPL/GPL"` in the object. Many tracing helpers require a GPL-compatible one.
- Carry source spans through the IR so verifier errors can point to a script line.

## Platform

- Kernel 5.8 or later with BTF enabled. 5.8 brings the ring buffer, `CAP_BPF` and `CAP_PERFMON`.
- Architectures: x86_64 and aarch64. Register and calling-convention details belong in one arch module.
- Don't assume 4 KiB pages. Apple Silicon kernels commonly use 16 KiB, and ring buffer sizes must be a power-of-two multiple of the page size.
- Development is on NixOS. Provide a `flake.nix` with a dev shell and a static package. Don't suggest apt or dnf, and don't assume `/usr/bin` paths.

## Commands

The dev shell comes from `flake.nix` (nixpkgs Rust, no overlay). `.envrc` loads it through direnv: run `direnv allow` once, or use `nix develop`.

```sh
cargo build
cargo test                  # must pass without root
cargo clippy --all-targets -- -D warnings
cargo fmt
nix build .#static          # static musl release binary in result/bin/creeprs
nix flake check             # build + tests, clippy and fmt, as CI will run them
just vm-test VM             # root tests in a Lima VM (debian-13, debian-11, debian-13-arm64)
just itest VM               # integration tests against a Lima VM
```

The dev shell's rustc has no musl target, so `cargo build --target ...-musl` won't work there. Use `nix build .#static` instead. It uses nixpkgs' `pkgsStatic` toolchain, which comes from the binary cache.

Build as a normal user and use `sudo` only to run the finished binary. Never run `sudo cargo`.

## Testing

- **Unit tests:** parser, type checker and instruction encoding.
- **Snapshot tests:** script in, readable eBPF disassembly out.
- **Verifier tests:** load each example script into a real kernel. These need root, so mark them `#[ignore]` and run them separately.
- **Integration tests:** `tests/integration` (nushell, `just itest VM`) against the Lima VMs: the language, every probe kind and the commands run on the VM with `--json` and workloads started by `-c`; remote mode runs from the host over SSH (delivery fallbacks, root, disconnects, cleanup after `kill -9`). Every test checks nothing is left on the VM. See `tests/integration/README.md`. Write tests against an x86_64 VM first; the arm64 VM is emulated and slow.
- **Kernel matrix (later):** NixOS VM tests over several kernel versions.

A codegen change isn't finished until its output has passed the real verifier. If you can't run privileged tests, say so and give me the exact command to run. Never claim that untested codegen works.

When the verifier rejects a program, read the full log and explain the cause before changing any code.

## Milestones

Work on one at a time. Each ends with something runnable.

### 0. Prove the ELF route
No parser. Hardcode a few instructions that count events in a map, build the ELF in memory, load it with Aya, attach it to a tracepoint and read the count back. This is the riskiest assumption, so test it first. If it fails, stop and discuss calling `bpf(2)` directly.

### 1. First real script
```
tracepoint:raw_syscalls:sys_enter /pid != 0/ { @[comm] = count(); }
```
Covers parsing, a predicate, builtins, a map key, `count()` and printing on Ctrl-C. Support `-e`, a file and stdin.

Also build these in now: the `runtime`/`protocol`/`output` split, time and memory limits, the helper allowlist, `check`, and `--json`.

### 2. Useful basics
- `printf`, plus `BEGIN` and `END` (these can run in userspace)
- Tracepoint arguments through `args`
- `sum`, `min`, `max`, `avg` and `hist`
- Scratch variables, `delete` and `interval` probes

### 3. Remote mode
`--host` over SSH with memfd delivery and the temp file fallback, plus `doctor`, `probes`, `--approved` and the run log. This is the point where the tool becomes useful in a real incident.

### 4. Kernel functions
kprobe/kretprobe, then fentry/fexit, with typed struct access from BTF.

### 5. User probes
uprobes, USDT, profiling probes, and stack traces with symbolization.

### 6. bpftrace/dtrace language niceties
What scripts can't do yet that bpftrace or DTrace scripts commonly do, found while writing `docs/language.md`. Kernel function probes, `retval`, `func`, struct access and casts belong to Milestone 4; stacks, symbols and profiling to Milestone 5. Pick from this list rather than doing it all, and leave out anything that only exists for compatibility.
- **Map values as data:** plain assignment (`@start[tid] = nsecs`), reading a value in an expression, and `delete` after use. This is the manual latency pattern; spans (Milestone 7) cover the common case, but scripts still need it for state such as "last seen". Needs a non-aggregate `MapValue`.
- **Time and identity builtins:** `nsecs` (`bpf_ktime_get_ns`), `elapsed` since the run started, `cpu`, `uid`, `gid`, `ppid` or `curtask`, `cgroup`, `username` (resolved in userspace).
- **Conditionals:** `if`/`else` and `a ? b : c` (predicates only for now, decided 2026-12-23). Revisit once maps can hold values, since state machines need them.
- **Bounded loops:** `unroll(N)`, or a bounded `for`/`while` (kernel 5.3+ allows bounded loops, which the verifier must still prove).
- **More aggregates:** `lhist(x, min, max, step)` (linear histogram), `stats(x)` (count, avg, total), and DTrace's `llquantize`. Printing: `print(@m, N)` for the top N, `zero(@m)`, DTrace's `normalize()`/`trunc()` and `printa` formats.
- **Thread-local variables:** DTrace's `self->x`, kept per thread across probes. Simpler to read than `@x[tid]`; builds on map values.
- **Strings:** `strncmp`, `str` of `__data_loc` tracepoint fields (variable ctx offsets), non-char array fields, `buf(ptr, n)` with `%r`/hex printing, `ntop()` for IPv4/IPv6 addresses, `join()` for argv arrays, `strftime()`/`time()` (formatted in userspace), and `%p`.
- **Integer types and casts:** sized integers (`(u32)x`, `(int8)x`), so masks and sign extension don't need arithmetic.
- **Script parameters:** `$1`, `$2` and `str($1)` from the command line, and `$#`.
- **Tracing one program:** `-p PID` to filter to a process (applied in the kernel like self-exclusion), and `-c CMD` to start a command, trace it and stop when it exits (`cpid`). Remote mode needs a decision on `-c`.
- **Map helpers:** `has_key(@m[k])` (or `k in @m`), `len(@m)`.
- **Tuples:** multi-value map values and `printf` of tuples, if aggregates alone prove limiting.
- Never, by design (observe only): `system()`, `signal()`, `override()`, `cat()` of arbitrary files, DTrace destructive actions (`-w`).

### 7. Pairs (originally spans)
The main language feature that sets this tool apart. See below.

### Later
several hosts at once, sending to a different architecture, Kubernetes nodes and hosts without `sshd`.

## Spans (draft design)

A span is an interval between two probes, matched by a key. It replaces the manual `@start[tid] = nsecs` pattern:

```
span read = kprobe:vfs_read -> kretprobe:vfs_read by tid {
  @us[comm] = hist(read.duration / 1000);
}
```

The compiler generates the start-time map, the subtraction, cleanup, and handling for ends with no matching start.

Work that changes threads can't be matched by `tid`, so each side can have its own key:

```
span io = tracepoint:block_rq_issue    by (args.dev, args.sector)
       -> tracepoint:block_rq_complete by (args.dev, args.sector)
```

Unlike Datadog or OpenTelemetry spans, these need no app changes, cover one host only, and are normally aggregated in the kernel rather than exported one by one.

Not decided yet:
- Keyword: `span` or `pair` (`interval` is taken by timer probes)
- Nesting, using a per-thread stack of open spans
- What happens when a key starts twice before it ends
- How stale entries expire

### Updated draft design:
I'd use pair. It says what the feature does, which is match two probes, and it has no baggage from Datadog/OpenTelemetry or timer probes. My runner-up is stopwatch, but it undersells the matching. I'd avoid trace, timer and join, which already mean other things.

For syntax, I'd declare the pair, then treat its completion as an ordinary probe. That keeps the awk-like probe /filter/ { action } shape:

pair read[tid] = kprobe:vfs_read -> kretprobe:vfs_read

read:end /read.ns > 1000000/ {
  @us[comm] = hist(read.ns / 1000);
}
[key] replaces by: It matches map syntax, @start[tid]. The key is evaluated separately at each probe, so your block I/O example needs it only once:
pair io[args.dev, args.sector] =
  tracepoint:block:block_rq_issue -> tracepoint:block:block_rq_complete
Different keys go on the probes: pair req = kprobe:foo[arg0] -> kprobe:bar[arg1]
with captures start-side values: These are then available as fields such as read.count:
pair read[tid] = kprobe:vfs_read with { count = arg2 } -> kretprobe:vfs_read
.ns replaces .duration: The unit is in the name.
open() shows what's stuck: interval:s:5 { print(open(read)); } lists unfinished pairs with their ages.

Separating the declaration from the action costs one extra line for simple cases. In return, you get filters and multiple handlers without new grammar.

For the undecided items, I'd start with:

Same key starts twice: Replace the old start and count it. This gives wrong durations for recursion, so document that.
Nesting: Make it opt-in later, e.g. pair nested read[tid] = ..., since per-thread stacks cost memory and only make sense for tid keys.
Stale entries: Use a fixed-size map and report drops. Don't expire by age by default, because the oldest entries may be the hung operations you're looking for.

One caution on the block example: (dev, sector) isn't always unique. Flush requests carry no meaningful sector, and a request that completes in parts can fire the end probe more than once. It's fine as an illustration, but the doc should note it.

## Other ideas that set it apart

Don't build these yet, but avoid designs that rule them out:
- Exemplars: keep the stack and arguments of the slowest events per histogram bucket
- A richer userspace stage with floats, joins and percentiles
- Export to Arrow/Parquet, Perfetto or OpenTelemetry

**Applies from the start:** never lose data silently. Count failed map updates, dropped ring buffer events and unmatched pairs, and print those counts next to the results they affect.

## Reference projects

- ply, https://github.com/iovisor/ply: simple codegen without LLVM, closest in spirit
- DTrace for Linux, https://github.com/oracle/dtrace: D compiled to BPF, linked with precompiled BPF functions
- bpftrace, https://github.com/bpftrace/bpftrace: language and semantics
- Aya, https://github.com/aya-rs/aya: 0.16.0 was the latest release seen when this was written. Check the current version and its docs rather than relying on memory, because the API changes between releases.

## Working style
- Never run a privileged or remote trace on the host or on a real remote host. Privileged runs inside local Lima VMs are allowed: use `just vm-run` and `just vm-test` (through `nix develop -c just ...` if direnv isn't loaded).
- Ask before changing anything under "Hard constraints" or "Decisions and why".
- Update this file when a decision changes or a milestone is finished.
- Commits should be small-ish, 500 lines or less of code, lock files and tests don't count.
- When a change reaches a sensible commit point, stop and commit the change, with a short summary line.

## Progress

CLAUDE.md is not under source control, so this section records progress between sessions.

### Milestone 0 (done 2026-12-23)
1. [x] Scaffold: `Cargo.toml`, `flake.nix` (nixpkgs only; static build via `pkgsStatic`), `.envrc`, MPL-2.0 `LICENSE`
2. [x] `src/codegen/insn.rs`: typed instructions and their 8-byte encoding. `Insn::Call` takes a `BpfHelperFunction`, the helper allowlist. Byte-exact unit tests
3. [x] `count_program()` and `MapDef` in `src/codegen/mod.rs`, and `src/elf.rs`: in-memory ELF via `object::write`, plus a round-trip test that parses it with `aya_obj::Object::parse`
4. [x] `src/runtime.rs` and the CLI: `creeprs count-syscalls [SECONDS]` loads, attaches to `raw_syscalls:sys_enter`, sleeps (default 5s, capped at 60s) and sums the per-CPU count. Root test: `cargo test -- --ignored counts_syscalls_in_the_kernel`.
5. [x] Lima testbed: `lima/debian-13.yaml` (kernel 6.12) and `lima/debian-11.yaml` (5.10), no host mounts. `justfile` wraps the cargo/nix commands and `vm-create`, `vm-start`, `vm-info`, `vm-run`, `vm-test`. The `static-tests` flake output builds a static test binary so the `#[ignore]` tests run in the VM. `just` is in the dev shell. `just vm-run` and `just vm-test` pass on Debian 13 (6.12) and Debian 11 (5.10). After `kill -9`, `bpftool` shows no leftover program, map or link, and nothing is pinned

### Milestone 1 (done 2026-12-23)
Parser: hand-written, with no parser crates (decided 2026-12-23). The parser drives the lexer: `next_token()` for ordinary tokens, and `probe_spec()` only where a probe can start, so probe names need no lexer modes. A predicate's closing `/` is the `/` followed by `{`, found with two tokens of lookahead. Diagnostics are data (stable kebab-case `Code`, byte `Span`, message, notes), and `render()` is separate so `--json` can reuse them.
1. [x] `src/syntax/{span,diagnostic,lexer}.rs`: spans, `Source` (1 MiB cap), diagnostics and renderer, lexer
2. [x] `src/syntax/{ast,parser}.rs`: recursive descent plus Pratt, nesting capped at 64. `src/input.rs`: `-e`, file, `-` or piped stdin, capped at 1 MiB. `creeprs check` parses and lists probes only. CLI uses clap. `count-syscalls` stays as the Milestone 0 demo until `run` replaces it
3. [x] `src/types/`: `check()` gives a `TypedScript` (blocks, attach points, typed exprs, `maps: Vec<MapInfo>`). Builtins `pid`, `tid`, `comm` (`Str { len: 16 }`). All integers are u64 for now (signedness is undecided). Tracepoints are looked up through the `Target` trait (`LocalTarget` reads tracefs); names must match `[A-Za-z0-9_]+` before they become paths. If tracefs can't be read (it is root-only on most hosts), `check` warns with `probe-unverified` instead of failing. Planned features get `unsupported` errors
4. [x] `src/ir.rs`: the IR is BPF instructions with symbolic labels and a span per instruction (`Builder`, `finish()` resolves offsets). `src/codegen/lower.rs`: `compile(&TypedScript) -> Compiled`, one program per block (`p0`, `p1`, ...) sharing maps `m0..`, `errors`, `scratch`. `r6` holds ctx, `r7` points to scratch. Keyed `count()` uses a preallocated `PERCPU_HASH` (`DEFAULT_MAP_ENTRIES` = 4096) with keys built in scratch, zeroed first. Keyless uses a one-entry `PERCPU_ARRAY`. A miss inserts 1 with `BPF_ANY`. A failed insert increments `errors[map index]`. Expression temps go at `r10-24` and below (62 slots), with `expression-too-complex` past that. `runtime::load()` is temporary until step 5. Root tests (`counts_syscalls_by_comm`, `every_construct_passes_the_verifier`) pass on 5.10 and 6.12
5. [x] `src/protocol.rs`: `Message::{Started, Map, Finished}`, serde-derived, `VERSION` 1. Strings are raw bytes. `src/runtime.rs`: `run(compiled, limits, emit)` checks limits (`check_map_memory`, typed `MapMemoryLimit`), blocks SIGINT/SIGTERM/SIGHUP and waits with `sigtimedwait` (`runtime/signals.rs`, no handler), loads, takes the maps out of `Ebpf`, drops it to detach, then reads. Hash keys are read through `[u8; N]` with a macro over sizes 8..=128, so keys are capped at `MAX_KEY_SIZE` = 128. `VerifierRejected` carries the failing instruction's span, parsed from the log's last `N: (` line. `src/output.rs`: human text (results on stdout, status on stderr, largest last, at most 1000 entries per map, failed updates next to their map, `escape()` for traced strings) or JSON Lines on stdout with `"schema": 1` first in every object (serde_json `preserve_order`). CLI: `run` and `check`, sharing `--duration` (no default and no maximum since 2026-12-23), `--map-entries` (4096), `--max-map-memory` (64M) and `--json`. `count-syscalls` is gone. Checked in both VMs: signals, `--json`, a full map, limits, closed stdout, and `kill -9` leaving no programs, maps or pins

### Milestone 3 (done 2026-12-24)
Decisions (2026-12-23):
- **Wire format:** length-prefixed `postcard` frames (pure Rust, MIT/Apache) carrying the `protocol` messages, with a version handshake first.
- **Temp file fallback:** automatic, with a notice, when Python 3.8+ is missing or memfd execution is blocked. The file is in a private directory and deleted once the process starts.
- **Privileges:** no sudo when the SSH user is root, otherwise the whole bootstrap runs under `sudo -n`. Never prompt. Fail clearly if sudo wants a password.
- Tests use the Lima VMs over SSH through `--ssh-command` and each VM's `limactl show-ssh` config.

1. [x] Wire framing and agent mode. `protocol::wire`: a `u32` little-endian length, then a postcard 2.0 (rc) value, capped at 4 MiB (`MAX_FRAME_BYTES`). The agent sends `Hello { version }`, the local side answers with its own `Hello`, then one `Request { action: Run|Check, source_name, script, limits }`, and the agent streams `Reply::{Diagnostic, Plan, Message, Failed, Done}`. `session::execute` runs a request for both local runs and the hidden `creeprs agent` command. `remote::agent::{serve, call}` are the two ends; `call` escapes control characters in all text from the agent (`output::escape_text`) and the local side clamps diagnostic spans to its copy of the script (`Diagnostic::fit_to`). The hidden `--agent-command 'sudo -n /tmp/creeprs agent'` starts an agent through `sh -c`, for testing before SSH delivery. Checked in the Debian 13 VM
2. [x] SSH delivery (`src/remote/`):
   - `ssh.rs`: `--ssh-command` is shell code run as `sh -c 'CMD "$@"'`, so our arguments need no quoting. Options (`-T`, `ConnectTimeout`, ControlMaster) are added only when its first word is `ssh`. Our ControlMaster (`ControlPersist=10m`, sockets in `$XDG_RUNTIME_DIR/creeprs` or `/tmp/creeprs-UID`, which must be ours and `0700`) is used only if `ssh -G HOST` shows none configured. Hosts starting with `-` are refused.
   - `preflight.rs`: one `sh` script as the SSH user prints `key=value` lines (arch, kernel, uid, BTF, `sudo -n`, Python 3.8+ with `memfd_create`, `vm.memfd_noexec`, and the first temp dir where a test script can run). `plan()` refuses another arch, kernels before 5.8 and non-root without `sudo -n`, warns without BTF, and picks the delivery. It runs in the foreground so ssh can prompt on the terminal, and opens the master the agent reuses.
   - `bootstrap.rs`: Python reads exactly N bytes into a memfd (`MFD_CLOEXEC`, plus `MFD_EXEC` when the sysctl exists) and `execve`s it; if that fails it copies to a temp file with a notice. Otherwise `sh` with `head -c`. The local side sends nothing after the binary until the agent's hello, so nothing is over-read. `agent --remove PATH` deletes a file copy at start (checked against `/proc/self/exe`), and the agent sets its comm to `creeprs`. Remote scripts go in single quotes to the login shell, so tests check they contain no `'` or `\`. A dynamically linked local build is refused (PT_INTERP check).
   - Remote stderr is relayed line by line with control characters escaped. The hidden `--temp-file` forces the fallback.
   - Checked from the host into both VMs through Lima's ssh config: check, run, temp file, Ctrl-C, `kill -9` of the local side, our own ControlMaster. Not yet checked: SSH as root (no sudo), hosts without Python or with `memfd_noexec=2`, and a security module blocking memfd exec (step 6).
3. [x] Stopping, self-exclusion and slow links:
   - The agent's watcher thread reads stdin after the request: a `Control::Stop` frame stops the run like Ctrl-C (SIGINT to the run thread), and end of input stops it at once (SIGHUP). The local side blocks stop signals right after spawning the agent and before starting any thread (a thread without them blocked takes them), then a stopper thread forwards the first one and exits on the second. Notices from other threads use a raw write to fd 2, since `Output` holds the stderr lock.
   - Self-exclusion: `session::own_processes()` walks up from this process, stops before any process whose parent is init (so the sshd listener is never excluded), and keeps the chain up to the last `sshd*` process, or only this process if there is none. `compile(.., exclude)` puts one tgid comparison per process at the top of every probe (`MAX_EXCLUDED` = 16). `Message::Started.excluded` names them, and `--include-self` turns this off. Root test `leaves_out_excluded_processes`. Process IDs are compared in the root PID namespace, so in a container the agent's own IDs won't match and nothing is excluded.
   - Slow links: replies go through a bounded queue (`REPLY_QUEUE` = 1024) to a writer thread. Printf events are dropped when it is full and counted in `Finished.dropped_events`; other replies wait. Checked in the VM with a slow reader: the run still stopped on time
4. [x] `doctor` and `probes`, both new `Action`s, so `--host` and `--json` work for them and their text is cleaned like other replies. Requests without a script carry an empty one named `-`.
   - `probes [PATTERN] [-v]` (`src/probes.rs`): lists tracepoints from the first readable tracefs events dir, sorted, capped at `MAX_PROBES` = 20,000. A pattern is a `CATEGORY:NAME` glob (`*`, `?`, optional `tracepoint:` prefix); one without `:` also matches the name alone; a plain word matches anywhere. `-v` shows each argument as `args.NAME: TYPE (C type)`, using the type checker's format parser. Root only, like tracefs.
   - `doctor` (`src/doctor.rs`): kernel (5.8+, warns on 5.8/5.9 about `delete` and reused per-CPU elements), architecture, privileges (root, `CAP_BPF`+`CAP_PERFMON`, or `CAP_SYS_ADMIN`), tracefs, BTF (warning only), lockdown (`confidentiality` is a problem), memlock (before 5.11), and `bpf`: creates and closes a 1-entry array and a ring buffer through raw `bpf(2)`. Exits 1 if anything is a problem. Remote `doctor` still needs root or `sudo -n`, since the preflight refuses otherwise.
   - Checked as a normal user locally (three problems) and on both VMs over SSH (ready)
   - Added before step 5 (decided 2026-12-24): wildcard probes, `--max-probes`, and the `probe` builtin.
     - Wildcards: `tracepoint:CAT:NAME` with `*`/`?` in either part expands, in the checker, to every match from `Target::tracepoints()` (glob in `types/pattern.rs`, shared with `probes`). No match is `probe-not-found`; an unreadable tracefs is an error (`probe-unverified`). A tracepoint named twice in a block is attached once. `args.x` must be in every match at the same offset with the same kind (the existing multi-probe rule), and the error names both tracepoints.
     - `Limits.max_probes`, `--max-probes` (default `DEFAULT_MAX_PROBES` = 100, at most 100,000): `types::check_probe_limit` refuses more attach points than that, pointing at the probe that matched the most (`too-many-probes`). Checked by the session before compiling, so `check` refuses too.
     - `probe`: typed `Str { len: PROBE_LEN = 64 }`. After a block is checked, `split_by_probe` replaces it with the probe's name as a string constant, so codegen and userspace never see `Builtin::Probe`. A kernel block with several probes that uses `probe` becomes one block (one program) per probe. Userspace blocks get the spec as written (`BEGIN`, `interval:s:1`). Longer names are refused. Example `open-calls.trace`.
     - Finding: detaching is slow with many probes, about 50ms per tracepoint (716 probes: 38s after the run; 358: about 16s). Detaching from 16 threads barely helped (19s to 16.7s), so the kernel serializes it, most likely tracepoint unregistration under `event_mutex`. Reverted. Results are printed only after detaching, so a run with hundreds of probes is slow to show them. With 20 or more probes the runtime sends `Message::Detaching` first, shown as "Detaching N probes; the kernel takes a moment for each." (decided 2026-12-24, rather than gating probes on a flag to print results first).
5. [x] Run log, plan hash, `--approved` (sha2 added: pure Rust, MIT/Apache):
   - `src/approval.rs`: `PlanIdentity::hash()` is SHA-256 over length-prefixed fields (a version tag, script, every limit, `include_self`, the expanded probe list, and the target's `uname` hostname, release and machine), shown as the first 16 hex digits. Computed on the target. `check` shows it with the host (`Plan.target`, `Plan.hash`, also in JSON). `run --approved HASH` (`Request.approved`) compiles, recomputes, and refuses with `plan-changed` before loading anything. The refusal doesn't print the new hash, so the way on is a new `check`.
   - `src/runlog.rs`: the local side appends JSON Lines to `$XDG_STATE_HOME/creeprs/runs.jsonl` (else `~/.local/state/...`), directory `0700`, file `0600` (tightened if looser), opened with `O_NOFOLLOW` and refused if owned by someone else. Only `run` is logged: a `start` line (time, uid, `$USER`, `$SUDO_USER`, host, script, limits, `include_self`, `approved`) and an `end` line with the same `id` (`finished` with the stop reason, `failed` with code and message, or `error`). A killed run leaves only the start. If the log can't be written, the run goes on with a notice. Under `sudo creeprs run` it goes to root's home.
   - Checked over SSH into both VMs: approved run, changed limit, changed script, other host; and the log after a normal run, a refusal, Ctrl-C, `kill -9`, and a `check` (not logged)
6. [x] Remote failure tests: `tests/remote/run.sh VM` (`just remote-test VM`) runs the static binary from the host against a Lima VM over SSH and checks each run's output and that nothing is left on the VM (no `creeprs` process, no `p<N>` program in `bpftool`, no `creeprs.*` temp dir, nothing under `/sys/fs/bpf`). Cases: memfd (exe is `/memfd:creeprs`), `--temp-file`, no Python (`/bin/false` bind-mounted over it), seccomp refusing `memfd_create` or `execveat` (`tests/remote/blocking-ssh` wraps the Python bootstrap in `systemd-run -p SystemCallFilter=~CALL`), `memfd_noexec=2` (6.12 lets init's value go back down; skipped on 5.10), SSH as root (no sudo), Ctrl-C, `kill -9` of the local side, the local `ssh` killed, a quiet link (local `ssh` stopped with SIGSTOP), and the agent killed. The VM changes are undone on exit. Passes on Debian 13 and 11. Fixes found on the way:
   - **Quiet links** (decided 2026-12-24): a connection can go quiet without closing (a laptop sleeping), and stock sshd has `ClientAliveInterval 0`. The local side's stopper thread sends `Control::Ping` every `PING_INTERVAL` (5s). The agent's `Link` notes when it last heard anything, and a monitor thread stops the run (as for end of input) after `LINK_TIMEOUT` (30s) of quiet, then `_exit`s if still running `LINK_GRACE` (10s) later (stuck writing results). A run stopped for its link reports `StopReason::Disconnected`. Plain ssh also gets `ServerAliveInterval=15`, `ServerAliveCountMax=3`.
   - `memfd_create` failing (seccomp, an LSM) now falls back to the temp file too, copying stdin straight to it.
   - `clean()` now escapes the plan's target and hash.
   - Lima's ssh config has a fixed `ControlPath` without the user, so `root@host` silently reuses the Lima user's master. The root test uses `-o ControlPath=none`. (Ours uses `%C`, which includes the user.)
7. [x] Docs: `README.md` (overview, commands, safety), `docs/remote.md` (exactly what happens on a traced host: connecting, preflight, memfd and temp file delivery, the agent, every way a run ends, what the host and the local machine record, plans and approval) and `docs/language.md` (the language as it is). `--temp-file` is now a visible flag, for hosts whose security tools flag memfd execution.

### TODO (from a review on 2026-12-24)
Pair bugs:
1. [x] Two ends at once can both match one start: run handlers only if the end's delete succeeded, count the loser as unmatched.
2. [x] Refuse the same probe on both sides of a pair (two unordered programs on one probe).
3. [x] Warn `unreachable-code` for handlers after an unconditional `exit()` handler.
Pair messages:
4. [x] `x.ns` outside `x:end`: say it's only available in `x:end` blocks. (Already did; member reads on untyped values now say `has no kernel type`.)
5. [x] `y:end` with no pair `y`: say there's no such pair and list the pairs.
6. [x] Kept pointers lose their BTF type (`x.f->f_pos` fails): keep the type.
Pair gaps:
7. [x] `check` lists pairs (name, key, kept values, handlers), also in JSON.
8. [x] Loss counts next to results: `print(open(x))` also shows unmatched/restarted/dropped so far.
9. [x] Explain that unmatched ends at the start of a run are calls already in progress.
10. [x] Predicates on a pair's sides: `kprobe:a /pid == 42/ -> ...`. Decided: start side only; the end side is refused (an unmatched end would leave its start open), and `NAME:end` blocks filter instead.
11. [x] Kept strings: `with { path = str(args.filename) }`.
12. [x] Nested pairs (`pair nested`), a per-thread stack of starts. Decided: `MAX_NESTING` = 8 starts per key in the map value (depth, then slots); past that counts `too_deep` (a 4th pair counter, `PAIR_COUNTERS`). Any key is allowed; the docs say it is for `tid` keys.
13. [x] Decide wildcards on both sides (`kprobe:vfs_* -> kretprobe:vfs_*`). Decided: warn `ambiguous-pair` unless the key uses `func` or `probe`; `[tid, func]` matches each function with its own return.
Wider:
14. [x] Warn about probes likely to fire very often with no predicate.
15. [x] Bounded `RLIMIT_MEMLOCK` raise on kernels before 5.11. `runtime/memlock.rs` raises the soft limit by estimated map memory + 16 MiB before loading (root test `loads_under_a_low_memlock_limit`).
16. [x] Test aarch64 (2026-12-24). `nix build .#static-aarch64` / `.#static-tests-aarch64` cross-build with `pkgsCross.aarch64-multiplatform-musl.pkgsStatic` (only the cross rustc builds locally). `lima/debian-13-arm64.yaml` is an emulated (qemu TCG) arm64 VM on 6.12; the system Lima already has `qemu-system-aarch64`. All root tests pass there (USDT has an arm64 site too), and every integration test that can run there (remote mode needs one architecture, so it checks the refusal instead). The fentry test needed to wait longer: loading a trampoline is slow under emulation.
17. [x] Bump the protocol version for `Message::Pair` and `Aggregate::Age`.
18. [x] Split `src/types/mod.rs` into submodules: `tests.rs`, `pairs.rs`, `probes.rs`, `places.rs`, `busy.rs`, `evaluate.rs`.
19. [ ] Milestone 6 leftovers. Done: `if`/`else` and `?:`, `has_key`/`len`, `stats`, `lhist`, `print(@m, N)`, `__data_loc` strings, `self->x`, `%p`, `strncmp`, `username`, `ntop` (IPv4), `strftime`, `join`, `-c CMD`. Left: `buf()`/`%r`, IPv6 `ntop`.

### Milestone 7: pairs (core done 2026-12-24)
Decided (2026-12-24, by the user, in "Updated draft design" above): keyword `pair`; `pair NAME[KEYS] = START -> END`, or a key on each probe; `with { name = expr }` captures; handlers are `NAME:end` blocks reading `NAME.ns` and `NAME.field`; `print(open(NAME))` lists open starts with ages; a key that starts again replaces the old start and is counted; no expiry, a full map refuses and counts; nesting later, opt-in.
1. [x] Parser: `pair` is recognised as the first probe token; a probe spec ends at `->`; `Lexer::next_is` peeks for `[` after a probe without reading a token. `ast::Pair`, `PairSide`.
2. [x] Checker (`pair_blocks`): each pair becomes two synthetic AST blocks, a start block at the declaration and an end block at its last handler (stable sort by position), carrying internal `StmtKind::PairStart`/`PairEnd { handlers }`, so all probe setup, wildcards and per-attach splitting are reused. Keys are checked per side and unified (strings to the longer length, `unify_pair_key`). `NAME.ns` and captures are hidden scratch variables named `NAME.x` (`$` names can't hold `.`); each handler's own variables are hidden after it. `TypedScript.pairs: Vec<PairInfo>`, `TypedStmt::{PairStart, PairEnd { handlers: Vec<Handler> }, PrintOpen}`. Limits `MAX_PAIRS` 16, `MAX_CAPTURES` 8 (integers only).
3. [x] Codegen: a `HASH` map `pairN` (key layout, value = start ns + one `u64` per capture, `map_entries` entries). Start: captures into scratch at `pair_base`, key at 0, lookup (counts `Restarted`), `bpf_ktime_get_ns`, update `BPF_ANY` (counts `Dropped`). End: lookup (counts `Unmatched` and leaves), copy into the vars, ns = now - start, delete, then each handler's predicate and statements. All handlers share one program because the kernel doesn't order programs on one probe. Counters are 3 per pair in `errors` after the lost-events slot (`Compiled::pair_counter_index`). A handler with an unconditional `exit()` ends code generation (unreachable code).
4. [x] Runtime: `runtime/pairs.rs` reads pair maps with raw `BPF_MAP_GET_NEXT_KEY`/`LOOKUP_ELEM` (value sizes vary). `Message::Pair(PairStats { open, restarted, unmatched, dropped })` at the end, for pairs with anything to report. `print(open(NAME))` sends a `MapSnapshot` named `open(NAME)` with `Aggregate::Age(ns)`.
- Root test `matches_pairs_in_the_kernel` (handlers, captures, unmatched, restarted, open, `open()`) passes on 5.10 and 6.12. Examples `read-pairs`, `block-latency`. Docs in `docs/language.md`.
- Not done: nesting (`pair nested`), string captures, predicates on a pair's sides, reading pair values outside handlers, `check` listing pairs by name.

### Milestone 6 (partly done 2026-12-24; paused for Milestone 7 at the user's request)
Done, each with docs in `docs/language.md` and root tests on 5.10 and 6.12:
1. [x] Builtins `nsecs`, `elapsed`, `uid`, `gid`, `ppid`, `cgroup`, `curtask`, `func` (helpers 5, 15, 35, 80 joined the allowlist). `elapsed` subtracts a start time the runtime writes into a one-entry `ARRAY` `start` before attaching. `curtask` and `ppid` are BTF kernel places (`curtask->x` works). `func` becomes a string constant, one block per function, like `probe`. Userspace blocks get `nsecs`/`elapsed` from the runtime (`types::map_exprs`).
2. [x] Map values: `@m[k] = expr` (any non-aggregate) is `MapValue::Value`, kept in a shared `HASH` (or `ARRAY` without a key), and `@m[k]` in an expression is `TypedExprKind::MapRead` (0 if missing). Read keys are built in their own scratch area (`lookup_base`), so a read can happen while a key or record is being built. A map's first assignment declares it before its value is checked, so `@n[k] = @n[k] + 1` works (not atomic across CPUs; documented). Not yet: strings as values, reads in userspace blocks, reads nested in read keys, reading aggregates. Protocol `VERSION` 2 adds `Aggregate::Value`.
3. [x] Casts: `(u8)`..`(u64)`, `(s8)`..`(s64)`, `uintN`/`intN`, lowered as masks and shift pairs (so `evaluate` handles them). `(struct NAME *)x` is a BTF kernel place; refused where pointers are user memory.
4. [x] Script arguments `$1`, `str($1)`, `$#`: positionals after the file, or all after `-e`. Constants in the checker; a missing one is `missing-argument`. In `Request.params`, `Plan.params`, the run log and the plan hash (`creeprs plan v2`).
5. [x] `-p PID`: `Request.pid`, `compile(.., only)`, one `tgid != pid` exit at the top of every probe. Shown by check and run, logged, hashed.
- Done later (2026-12-24, TODO item 19): `if`/`else` and `?:`, `has_key`/`len`, `stats`, `lhist`, `print(@m, N)`, `__data_loc` strings, `self->x`, `%p`, `strncmp`, `username`, `ntop`, `strftime`, `join`.
- `-c CMD` (decided 2026-12-24): local only; `--host` refuses it and agents refuse a request with one (on a traced host it would run as root). The command is forked and held on a pipe until the probes are attached and `BEGIN` has run, then traced like `-p`. A plain command (no shell syntax) is exec'd directly; one with shell syntax runs under `sh -c`, and since dash forks even a lone command, only that shell is traced. The run stops when it exits (`StopReason::CommandExited` with its status); one still running when the run stops gets SIGTERM, then SIGKILL after 1s. In the plan hash and the run log. Protocol `VERSION` 6.
- Not done: loops, `zero`, tuples, `buf()`, IPv6 `ntop`.

### Milestone 5 (done 2026-12-24)
1. [x] uprobe/uretprobe: `src/symbols.rs` reads ELF function symbols (`.symtab` and `.dynsym`, with `object`'s `read_core`, pure Rust) and maps addresses to file offsets through the loadable segments. `find_binary`: an absolute path, a program in `PATH`, or `libNAME.so*` in the usual library directories (no `ld.so.cache` yet). The lexer lets `uprobe:`, `uretprobe:` and `usdt:` names hold `/`. `AttachPoint::User` carries the file offset the checker found, so aya attaches exactly what `check` showed. Arguments are untyped registers `args.arg0..5` (`FieldKind::Pointer`, c_type `u64, untyped`), user memory for `str()`; `retval` is signed 64-bit. `Target::user_functions()` (default reads the local file; `FakeTarget` has a fake table).
2. [x] profile: `profile:hz:N` (or `s`/`ms`/`us`, and `profile:99hz`), at most `MAX_PROFILE_HZ` = 1000 per CPU. A CPU clock perf event per online CPU (`aya::util::online_cpus`); section `perf_event`. Builtin `cpu` (`bpf_get_smp_processor_id`).
3. [x] Stacks: `kstack`/`ustack` are `Type::Stack { user }`, allowed only as map keys (`refuse_stack`). Decided 2026-12-24 after a collision in testing: not the kernel's `STACK_TRACE` map, which refuses a stack whose bucket holds a different one (`EEXIST`, about n²/2·buckets, so lossy long before full). Instead `bpf_get_stack` into scratch, a 64-bit hash over all 127 words unrolled in the program (multiply by 2^64/φ, xor-shift), top bit set, and the frames saved in a `HASH` map `stacks` (`map_entries` entries, `BPF_NOEXIST`) under it. A key word without the top bit is the errno; a hash missing from the map means it was full. Both show as `Value::Stack { lost: Some(reason) }`. A `ustack` key is 16 bytes: hash, then tgid. `runtime/stacks.rs` names frames while decoding keys (`maps::StackNamer`): `/proc/kallsyms`, and for users `/proc/PID/maps` plus `SymbolTable` of the file via `/proc/PID/root`. The runtime reads memory maps of new pids in ustack keys once a second (`PROCESS_SCAN_INTERVAL`, at most 1024), so processes that exit during the run keep names; shorter-lived ones show addresses (`BPF_F_USER_BUILD_ID` would fix that). Rust and C++ names are demangled (`rustc-demangle`, `cpp_demangle`, pure Rust).
4. [x] USDT: `src/usdt.rs` parses `.note.stapsdt` (address moved by `.stapsdt.base`, semaphore, arguments as `Location::{Register, Memory, Constant}` via `arch::register_offset`; `%rip`-relative and indexed operands are unsupported). `AttachPoint::Usdt` attaches as a uprobe at each site. `Field.source` (`FieldSource::{Context, Slot, UserMemory{disp}, Constant}`) replaced `indirect`; `Load` gained `user` (`bpf_probe_read_user`, 112). Probes with a semaphore are refused (a wildcard leaves them out with a warning), since enabling them changes the process and aya has no `ref_ctr_offset`.
- Blocks whose probes each get a program (fentry, fexit, usdt: `AttachPoint::one_per_program`) are type-checked once per attach point, so `args`/`retval` may differ between them (`fexit:vfs_read*` with `retval` now works). Body warnings are kept from the first pass only.
- `probes` lists `uprobe:FILE:PATTERN` functions and `usdt:FILE[:PATTERN]` probes. Examples `bash-commands`, `malloc-sizes`, `cpu-stacks`.
- Root tests `traces_user_functions`, `samples_every_cpu`, `names_stack_frames`, `names_stacks_of_processes_that_exit` (a child copy of the test binary), `reads_usdt_arguments` (a note written with inline asm) pass on 5.10 and 6.12. Not checked: aarch64 (register names, operand forms, and its stacks), USDT in real programs (Debian's libc and python3 have no notes).

### Milestone 4 (done 2026-12-24)
1. [x] `src/btf.rs`: our own BTF reader (aya-obj's BTF internals are crate-private). `Btf::vmlinux()`, `kind`, `resolve` (typedefs and modifiers), `size`, `function(name) -> Signature`, `member(id, name)` (searches anonymous members, gives bit offset and bitfield size), `describe(id)` for C names, `function_names()`. A `#[cfg(test)] builder` makes fake BTF for unit tests (`FakeTarget` has a small `struct file`, `dentry`, `qstr` and friends).
2. [x] kprobe/kretprobe: `AttachPoint::Function { function, probe: FunctionProbe, span }`. `src/arch.rs` holds the `pt_regs` offsets of argument registers and the return value (x86_64 and aarch64). Arguments are named from BTF (`argN` if unnamed); arguments on the stack are refused. A kretprobe has `retval` but no `args`. Wildcards use `Target::kernel_functions()`: vmlinux BTF functions, intersected with `available_filter_functions` when tracefs is readable (so module functions aren't offered). A block's probes must all be of one kind. Without BTF a kprobe still attaches, with a `probe-unverified` warning, but can't read arguments.
3. [x] Struct access: `->` and `.` (both follow pointers) on any value with a BTF type (`Field.btf_type`). The checker resolves the chain into `TypedExprKind::Load { ptr, offset, size }` (one `bpf_probe_read_kernel` into a stack temp per pointer, so a NULL reads as 0) and `ReadStr` for `char` arrays, so codegen needs no BTF. `bpf_probe_read_kernel` (113) joined the allowlist. Bitfields are refused. Errors list the struct's members.
4. [x] fentry/fexit: arguments come from the trampoline's u64 slots (`Field.indirect`, read with `Load` from `TypedExprKind::Context`; the verifier refuses arithmetic on a direct ctx load), and fexit's `retval` follows them. More than 12 slots are refused. aya loads a trampoline per function (`FEntry::load(fn, &aya::Btf)`), so `split_by_probe` gives each function its own block and program. ENOTSUPP (524) at load becomes "this kernel can't attach fentry..." (arm64 before 6.0).
5. [x] `probes`: a `kprobe:`/`kretprobe:`/`fentry:`/`fexit:` prefix lists kernel functions only, `tracepoint:` tracepoints only, and no prefix both (functions as `kprobe:`). `-v` shows `args` and `retval` as that kind of probe sees them (`ProbeInfo.retval`). `doctor` has an `fentry` check by kernel version (x86_64 5.5, arm64 6.0) rather than loading a program. Docs and examples `files-read`, `tcp-sends`, `vfs-calls`.
- Root tests `reads_kernel_function_arguments`, `reads_kernel_struct_members`, `reads_trampoline_arguments` pass on 5.10 and 6.12. Not checked: aarch64 (no VM yet), so its register offsets and fentry on 6.0+ are untested.
- Known limits: module functions (their BTF is in `/sys/kernel/btf/MODULE`) aren't supported. No casts yet, so a `void *` can't be followed.

### Milestone 2 (done 2026-12-23)
Decisions (2026-12-23):
- **Signedness: each value keeps its own, and signed wins when they mix.** Tracepoint fields keep their declared signedness, `pid`/`tid`/counts are unsigned, and literals are signed (unsigned if over `i64::MAX`). A binary operation is signed if either side is. Shifts follow the left side. Signed division and modulo are emulated, because `sdiv` needs kernel 6.6.
- **`BEGIN`, `END` and `interval` run in userspace for now, without locking that in.** `printf`, `print(@m)`, `clear(@m)` and `exit()` are actions with one definition. Userspace blocks perform them directly, and kernel probes send them as ring buffer records. Where an `interval` block runs is a compiler decision, so a kernel perf-event version can come later without changing what scripts mean.

1. [x] Signedness: `Type::Int { signed }` (`Type::I64`/`U64`, listed as `int`/`uint`), `types::operation_is_signed`, `Value::{Int(i64), Uint(u64)}` in the protocol. `-x` and comparisons are signed, `~x` keeps its type. Signed `/` and `%` divide magnitudes and fix the sign (`signed_divide`). Root test `computes_integers_in_the_kernel` passes on 5.10 and 6.12
2. [x] `printf` and `exit()`: `src/format.rs` parses formats for both the checker and output (C subset, widths up to 256). Records are a `u32` kind, a `u32` format index, then args laid out like keys, built in scratch and sent with `bpf_ringbuf_output` and `BPF_RB_NO_WAKEUP` to a 256 KiB ring (`RING_BUFFER_SIZE`). Lost events go in the last slot of `errors`. The runtime polls every 100ms, and stops on `exit()` or after `--max-events` (10,000). The kernel rejects unreachable code, so nothing after `exit()` is generated, with an `unreachable-code` warning
3. [x] `BEGIN`/`END` in userspace (`BlockKind`, `Compiled::{begin, end}`, `runtime::Session::run_userspace`), with `printf`, `print`, `clear` and `exit`. Constant expressions are evaluated by `types::evaluate`, tested against the kernel's results. `print`/`clear` are userspace-only for now, and builtins and map updates are refused there. Only non-empty maps are printed at the end
4. [x] Tracepoint `args` (`types/tracepoint.rs`, `Lookup::Found(format)`), plus `str()`. Syscall tracepoints store raw 8-byte registers marked `signed:0`, so width and signedness come from the C type (glibc passes `int` args zero-extended). `str()` only takes a pointer argument: user read for `syscalls:*`, kernel read elsewhere. Not yet: `__data_loc` strings (need a variable ctx offset, which the verifier refuses for direct loads) and non-char arrays. User strings read at syscall entry can come back empty if the page isn't faulted in yet
5. [x] `sum`, `min`, `max`, `avg`, `hist`: `MapValue` is fixed by a map's first use (`map-value-mismatch` otherwise), with signedness unified like keys. Each CPU keeps a `u64` (count, sum, hist) or two (`min`/`max`: value and a set flag, since other CPUs' slots read as zero; `avg`: sum and count). The protocol carries `Aggregate`, and `MapMeta.value` names it (`sum(int)`). `runtime/maps.rs` dispatches aya's typed maps on key and value size. A histogram is keyed by the script's key plus a `u64` bucket (`hist_bucket`: 0 negative, 1 zero, 2 + floor(log2 v)), so its key is 8 bytes longer (`kernel_key_size`). The update stack slot is 16 bytes at `r10-24`, and temps start at `r10-32`. Root tests `aggregates_values_in_the_kernel` and `buckets_histograms_in_the_kernel` pass on 5.10 and 6.12
6. [x] Scratch variables: `$x = v` and `+=` and the like, scoped to one run of a block (`unset-variable` before the first set, so also in predicates). The type is the one last set, but can't switch between int and string. Kernel: slots in `scratch` after the key/record area (`TypedBlock::vars` holds sizes, at most `MAX_VAR_BYTES` = 4 KiB per block), with string slots zeroed before each set. Userspace: `evaluate(expr, vars)`. Root test `uses_scratch_variables_in_the_kernel` passes on 5.10 and 6.12
7. [x] `delete(@m[keys])` (kernel only; not for keyless maps or histograms yet) and `interval:s:N`/`ms:N`/`Ns`/`Nms` probes (10ms to 24h). Intervals are `BlockKind::Interval { period }` with the userspace rules of BEGIN/END, and the runtime loop runs them when due, skipping missed runs. `print()` counts toward `--max-events`. Root tests `deletes_map_entries_in_the_kernel` and `runs_interval_blocks` pass on 5.10 and 6.12

### Notes for later steps
- Per-CPU hash elements are reused after `delete`. Kernels before the fix "bpf: Zero-fill re-used per-cpu map element" (5.10, backported to some stable kernels) leave other CPUs' old values in a reused element, so counts after a delete can come out too high there. `doctor` warns about this on 5.8 and 5.9.
- A map must be assigned above a `delete` of it (the checker goes in order). Two passes would lift this if it bites.
- `examples/*.trace` are listed in `EXAMPLES` in `runtime.rs` (a unit test checks the list against the folder), and the root test `every_example_runs` loads each. `just vm-example VM NAME DURATION` runs one in a VM.
- Tracepoint `char[N]` fields carry stale bytes after the NUL (the per-CPU trace buffer is reused), so codegen masks them after copying (`truncate_at_nul`).
- Conditionals: predicates only was decided 2026-12-23; the user asked for `if`/`else` and `?:` on 2026-12-24 (TODO item 19), now done. `TypedStmt::If`, `TypedExprKind::Cond`; a variable set on one side only is "might not be set" (`VarInfo.set`); `types::always_exits`. Strings compare with `==`/`!=` anywhere an integer goes. Codegen relies on every string in scratch being zero after its first NUL (`compare_strings`); keep that true for any new string source.
- `BpfHelperFunction` is the observe-only allowlist. Add a helper only in the same change as the code that emits it. Don't add helpers the kernel refuses in tracing programs (spin locks), or helpers newer than kernel 5.8 without a fallback.

- Values shown as text (2026-12-24): `Type::Formatted(User | Ipv4 | Time { format })` is an integer in the kernel (the checker gives the inner expression this type, so codegen needs nothing new), turned into `Value::Str` by `runtime/shown.rs` on the traced host, so the protocol is unchanged. Map keys and `printf %s` only; `strftime()` is refused as a key (one entry per event). `src/timefmt.rs` is our own strftime subset (plus `%f`) over musl's `localtime_r`. `Type::Joined` (`join()`) is 16 fixed 64-byte slots joined by userspace, printf only (too big for a key).
- `self->x` is the map `self->x[tid]`, made by the parser; no script map name can hold `->`. `ast::is_thread_map`. Integers only; not printed at the end except for failed updates.
- `strncmp` compares only the words covering the first n bytes (`compare_strings(.., limit)`), masking the last; 0 means equal, as in C.
- `__data_loc` strings: ctx pointer plus the masked low 16 bits, read with `bpf_probe_read_kernel_str`. The verifier allows that arithmetic on 5.10 and 6.12 (as root).
- Protocol `VERSION` 5 (stats, lhist).

### Findings (aya 0.16.0, aya-obj 0.6.0, object 0.40.0)
- aya 0.16 needs Rust 1.98 or newer, and depends on object 0.40 with `write` enabled. Use 0.40, not 0.41.
- aya-obj finds programs in executable sections named `tracepoint/...`, one per `SymbolKind::Text` symbol with a non-zero size. Legacy maps go in a `maps` section, one `SymbolKind::Data` symbol per map, holding a `bpf_map_def` of at least 20 bytes. `pinning` defaults to `None`. The license goes in a `license` section. A `.BTF` section is not needed for tracepoints.
- Map relocations: aya only checks the target symbol, not the relocation type. Use `R_BPF_64_64` on the `ld_imm64` instruction.
- object writes BPF relocations as REL, with the addend stored in the section data. A non-zero addend would overwrite instruction bytes, so the addend must always be 0.
- aya 0.16 does raise `RLIMIT_MEMLOCK` (found 2026-12-24; this note used to say it doesn't): on EPERM from map creation before 5.11 it sets it to unlimited, once per process, and retries (`with_raised_rlimit_retry`). We raise it first by what the run needs, so it stays bounded unless that isn't enough.
- aya's typed maps need key sizes known at compile time. aya implements `Pod` for `[T; N]`, so the runtime dispatches on key size instead of using raw `bpf(2)`.
- The nix build sandbox has no `/sys`, so unit tests must not read `/sys/devices/system/cpu/possible` (`nr_cpus`) or tracefs.
- On musl `pthread_t` is a pointer (not `Send`), and naming `libc::time_t` is deprecated. Use `tgkill`/`gettid` and `as _`. Only the static test build catches these, so run `just vm-test` before committing runtime changes.
- `codegen::count_object()` is only a fixture for the ELF tests now.
- libtest with `--test-threads=1` runs tests on the main thread, so a test's `comm` is the binary name. Read `/proc/thread-self/comm` instead of guessing.
- Feedback loop seen locally: `printf` on `raw_syscalls:sys_enter` mostly traced creeprs's own writes (and `sshd-session` over SSH). Fixed by self-exclusion (Milestone 3 step 3), which applies to local runs too.
- Busy probes: `types::busy_probe_warnings` (lists `BUSY_TRACEPOINTS`, `BUSY_FUNCTIONS`), run by the session unless `-p` is given.
- Tracepoint links are tied to file descriptors (`bpf_link_create`, or perf_event plus an ioctl), so they detach when the process exits.

