# AGENTS.md

## What this is

A bpftrace/DTrace-like dynamic tracer for Linux, written in Rust. It reads an awk-like script from an argument, a file or stdin, compiles it to eBPF, loads and attaches it, then aggregates and prints the results.

**Goal:** safe, zero-install production tracing for a human. The main user is an engineer in the middle of an incident, on a host with no tracing tools installed, where changes are restricted. They point the tool at a host over SSH, ask a question, get an answer, and leave nothing behind.

When two designs compete, prefer the one that is safer on a struggling production host, then the one that is quicker to use under pressure.

It ships as **one static binary with no runtime dependencies**: no LLVM, libbpf, libclang, kernel headers or shared libraries.

The tool is called **scry** (named 2026-12-24). The binary and library are `scry`; the Cargo package is `scrytrace`, since `scry` is taken on crates.io. Scripts use the `.scry` extension.

**Status:** everything in "What it does" below works. It is tested on x86_64 with kernels 5.15, 6.8 and 7.0 (Ubuntu 22.04, 24.04 and 26.04 VMs) and on aarch64 with 7.0; earlier it was also tested on 5.10 and 6.12. What's left is in the TODO list at the end.

## Hard constraints

- Never put LLVM, clang, libbpf, bcc, libelf, bpftool or bpftrace into the product, whether at build time, link time or runtime. The dev shell may include them for checking our work, for example `llvm-objdump` and `bpftool`. Prefer pure-Rust crates, and ask before adding any crate that links C.
- The release binary must be fully static (musl).
- **Observe only.** Never emit helpers that change system behavior, including `bpf_override_return`, `bpf_send_signal`, `bpf_send_signal_thread` and `bpf_probe_write_user`. Keep an allowlist of helpers in `codegen`, and test that nothing outside it can be emitted. One exception (decided 2026-12-24, as other tracers do): a USDT probe guarded by a semaphore may be enabled through the kernel's uprobe reference counter (`ref_ctr_offset`). The kernel raises the semaphore in each process while the probe is attached and lowers it on detach; we never write to a process ourselves. `check` and `run` say when this happens.
- **Always bounded.** Every run has caps on probes, map memory and output (`--max-events`). Users can raise a cap explicitly, but can't end up without one by accident. The time limit is the exception (changed 2026-12-23): there is none unless `--duration` is given, so a run lasts until Ctrl-C, `exit()` or another cap. A run with no probes, no intervals and no time limit stops right after `BEGIN`.
- **Leave nothing behind.** Never pin BPF objects. Probes must detach when the process exits, is killed or loses its connection.
- Aim for "bpftrace-like", not bpftrace-compatible. Don't add a feature only because bpftrace has it.
- ply is GPL-2.0. Read it for ideas, but don't copy or closely translate its code.

## Working style

- Never run a privileged or remote trace on the host or on a real remote host. Privileged runs inside local Lima VMs are allowed: use `just vm-run`, `just vm-test` and `just itest` (through `nix develop -c just ...` if direnv isn't loaded).
- Ask before changing anything under "Hard constraints" or "Decisions and why".
- Update this file when a decision changes or a TODO item is finished. Record decisions under the area they belong to, not as history.
- Commits should be small-ish, 500 lines or less of code, lock files and tests don't count.
- When a change reaches a sensible commit point, stop and commit the change, with a short summary line.

## Architecture

```
script -> lexer/parser -> AST -> type check (BTF, tracefs, ELF symbols) -> typed script
       -> IR (BPF instructions, symbolic labels, spans) -> eBPF bytecode
       -> in-memory ELF -> aya::Ebpf::load(&bytes) -> attach
       -> read maps / ring buffer -> protocol messages -> format and print
```

One crate. `syntax`, `types`, `ir` and `codegen` work without root and without loading anything, so they are unit tested. `runtime` and `output` communicate only through `protocol`: locally a function call, remotely the same messages over SSH.

| Module | Job |
|---|---|
| `syntax/` | Lexer, parser (hand-written recursive descent plus Pratt), AST, spans, diagnostics |
| `input` | Script from `-e`, a file, `-` or piped stdin (1 MiB cap) |
| `types/` | Type checker: `mod` (expressions, maps, statements), `probes` (attach points, per-probe splitting), `pairs`, `places` (BTF struct access), `tracepoint` (format parsing), `target` (`Target` trait, `LocalTarget`; `FakeTarget` in tests), `pattern` (globs), `busy` (busy-probe warnings), `evaluate` (constant and userspace evaluation), `tests` |
| `btf` | Our own BTF reader for `/sys/kernel/btf/vmlinux` |
| `symbols`, `usdt` | ELF function symbols for uprobes; `.note.stapsdt` parsing |
| `arch` | `pt_regs` offsets and register names for x86_64 and aarch64 |
| `ir` | Instructions with symbolic labels and a span each; `finish()` resolves jumps |
| `codegen/` | `insn` (encoding, helper allowlist, disassembler), `lower` (typed script to programs), `mod` (`Compiled`, map definitions) |
| `elf` | In-memory ELF object for aya |
| `format`, `timefmt` | `printf` format parsing (checker and output share it); our own strftime subset |
| `runtime/` | Load, attach, run loop, limits; `maps` (reading and decoding), `stacks` (symbolization), `raw` (maps with values of varying size, through `bpf(2)`), `shown` (values shown as text), `command` (`-c`), `signals`, `memlock`. Emits messages, never prints |
| `protocol/` | Versioned messages (`VERSION` 12); `wire`: postcard frames for remote mode |
| `output` | Human text or JSON Lines from messages; escapes traced text |
| `session` | Runs one `Request` (run, check, probes, doctor) for both local runs and the agent |
| `remote/` | `ssh` (command line, ControlMaster), `preflight`, `bootstrap` (memfd or temp file), `agent` (both ends of the link) |
| `approval`, `runlog` | Plan hash for `--approved`; the local run log |
| `probes`, `doctor` | The `probes` and `doctor` commands |

Outside the crate, `editors/vim` holds Vim syntax highlighting, filetype detection and a filetype plugin. A unit test (`vim_syntax_knows_every_name`) checks its `syn` lines name every entry of `types::FUNCTIONS`, `PAIR_FUNCTIONS`, `KEYWORDS`, the builtins and the probe kinds, so add a new one there too. `editors/tree-sitter-scry` is a tree-sitter grammar (`grammar.js`, with an external scanner in `src/scanner.c` for probes and a predicate's closing `/`, mirroring `probe_spec` and the parser's `/` rule) plus highlight and fold queries; `src/parser.c` and the other generated files are committed, and the `tree-sitter` flake check fails if they don't match `grammar.js`. The highlight queries are written so no two patterns capture one node, since Neovim lets the last match win and Helix the first. `tree_sitter_highlights_know_every_name` checks `queries/highlights.scm` like the Vim test does, so a change to the syntax means updating the grammar, its corpus (`just tree-sitter`) and both editors' files. `.gitattributes` shows `*.scry` as Awk on GitHub until Linguist knows scry.

### Decisions and why

- **Use `aya` (userspace) only.** `aya-ebpf` is compiled ahead of time by rustc and LLVM, so it can't compile user scripts at runtime.
- **Generate our own bytecode.** Naive codegen that spills values to the stack is fine. Don't write an optimizer or a clever register allocator without a measured need.
- **Hand Aya an in-memory ELF** built with the `object` crate. Aya's loader expects an ELF, and this keeps its map relocation and attach code. If it gets too awkward, the fallback is calling `bpf(2)` directly. Keep this behind the `elf`/`runtime` boundary so it can be swapped.
- **No CO-RE relocations.** We compile on the machine being traced, so read field offsets from `/sys/kernel/btf/vmlinux` and hardcode them.
- **No C headers or `#include`.** Kernel types come from BTF only.
- **Aggregate in the kernel** with per-CPU maps, and merge across CPUs in userspace.
- **`printf` formats in userspace.** The kernel side sends a format ID and raw arguments over a ring buffer.
- **The tool is MPL-2.0. Generated programs declare `"Dual MPL/GPL"`.** The kernel only allows GPL-only helpers, such as `bpf_probe_read_kernel` and the ring buffer helpers, when the program's `license` section holds one of the exact strings in `include/linux/license.h`. Plain `"MPL-2.0"` isn't on that list, but `"Dual MPL/GPL"` is, and it matches the tool's license. Document which string we embed and why. Dependencies must stay compatible with MPL-2.0, such as MIT or Apache-2.0. Never copy GPL code (for example ply) into the tree.

### Other decisions

- **Loops share one budget of passes:** in probes on kernels without `bpf_loop`, loops, nested ones multiplied, run a body at most `MAX_LOOP_PASSES` = 100 times. The verifier follows each pass of a real loop, and keeps every branch it hasn't taken yet on a stack it caps at 8192 entries (`The sequence of 8193 jumps is too complex`), so a cap of 1000 passes left room for only about 8 branches per pass. Unrolled passes count against the same stack, hence one budget for both.
  - With constant bounds, `for $i in A..B` is unrolled in the checker: the body is checked once per value with `$i` a constant and flattened into the statement list, or more than 100 passes are refused.
  - Otherwise it is `TypedStmt::Loop` with a `Counter`: `$i` and the end are hidden scratch variables, the bounds are evaluated once, and the loop stops after `max_passes`, which is 100 divided by the unrolled passes around and inside it (`Checker::deepest`). A loop stopped there is counted in `errors` (kernel) or `Session::cut_loops` (userspace) and reported as `Finished.cut_loops`. A loop like that can't contain another one. Codegen keeps the pass count in a stack slot, where the verifier knows its value, since scratch values are unknown to it; the slot is dead after the loop, so states after it still prune.
  - **Long loops** (`MAX_LONG_LOOP_PASSES` = 10,000 passes, not divided by unrolled loops): in userspace blocks, and in probes when `Target::has_bpf_loop()` (kernel release 5.17 or later, by `uname`; a backport goes unnoticed, which only means shorter loops). There a `Counter` loop has `callback` set, and so does a constant loop of more than 100 passes, which isn't unrolled. Codegen lowers the body into a `Callback` (its own `Builder`, temps from `r10-32` again) and calls `bpf_loop(n, callback, &slots, 0)`, `n` clamped to the cap. The slots on the program's stack hold ctx, then a stop flag: the callback reloads ctx into `r6` and scratch into `r7`, and on `break` or `exit()` sets the flag to 1 or 2 and returns 1, so the program jumps to its own exit for 2. The counter is incremented in the callback. An inner loop must still be unrolled, within 100 passes. Older kernels keep the verifier-followed loop.
  - `break` jumps to the end of the innermost loop. An unrolled loop whose passes contain a `break` stays a `TypedStmt::Loop` with no counter, for the jump to have an end. A variable set in a loop with a `break`, or with bounds that aren't constants, isn't set after it.
- **Probe groups and filters are expanded by the parser:** `probes NAME = ...` becomes its probes wherever the name is used as a probe, and `filter NAME = expr` becomes its expression (with the declaration's spans) in predicates, so the checker and codegen never see them. They and pairs share one namespace, declared above use. A filter's expression ends where the next item starts, so the parser rewinds the lexer to read that token again as a probe. A block mixing kinds of probes is checked once per kind.
- **Hand-written parser**, no parser crates. The parser drives the lexer: `next_token()` for ordinary tokens, `probe_spec()` only where a probe can start, so probe names need no lexer modes. A predicate's closing `/` is the one followed by `{`. Nesting is capped at 64.
- **Diagnostics are data:** a stable kebab-case `Code`, a byte `Span`, a message and notes. `render()` is separate, so `--json` reuses them. Error codes are part of the JSON interface; don't rename them.
- **Signedness:** each value keeps its own, and signed wins when they mix. Tracepoint fields keep their declared signedness, `pid`/`tid`/counts are unsigned, literals are signed (unsigned past `i64::MAX`). Shifts follow the left side. Signed `/` and `%` are emulated, since `sdiv` needs 6.6.
- **`BEGIN`, `END` and `interval` run in userspace, without locking that in.** `printf`, `print`, `clear` and `exit` are actions with one meaning; userspace blocks perform them directly, kernel probes send them as ring buffer records. Where an `interval` block runs is a compiler decision, so a perf-event version can come later without changing what scripts mean.
- **Stacks don't use the kernel's `STACK_TRACE` map,** which refuses a stack whose bucket holds a different one (`EEXIST`), so it loses stacks long before it is full. See "Stacks" below.
- **Detaching many probes is slow** (about 50ms per tracepoint, serialized in the kernel; threads didn't help). With 20 or more probes (`STOP_FLAG_PROBES`), every program first checks a one-entry array `stopped` and does nothing once it is set (an array lookup per event). When the run stops, the runtime sets it, waits 20ms for programs already running, drains the ring buffer, runs `END` and sends the results, then sends `Message::Detaching` and detaches. With fewer probes it detaches first, which is quick.
- **Protocol changes bump `protocol::VERSION`.** Strings are raw bytes in the protocol and escaped only by `output`.

## What it does

The user-facing language is documented in `docs/language.md`, remote mode in `docs/remote.md`. These notes are about how it is built.

### Commands and limits

- `run` and `check` share `--duration` (no default), `--map-entries` (4096), `--max-map-memory` (64M), `--max-events` (10,000), `--max-probes` (100, at most 100,000), `-p PID`, `-c CMD`, `--include-self`, `--json` and script arguments.
- `check` compiles against the target and prints the plan (probes, pairs, maps, estimated map memory, limits, target, hash), loading nothing. `probes [PATTERN] [-v]` lists tracepoints, kernel functions, uprobe functions and USDT probes, with argument types. `doctor` checks kernel version, architecture, privileges, tracefs, BTF, lockdown, memlock, fentry support, creates a map and a ring buffer through raw `bpf(2)`, and runs the syscall entry test below.
- Every command works with `--host` and `--json`.
- How a run stops (`StopReason`): time limit, nothing to trace, signal, `exit()`, event limit, lost link, or the `-c` command exiting.
- **`-p PID`:** one `tgid != pid` exit at the top of every probe. Busy-probe warnings are skipped.
- **PID namespaces:** when `/proc/self/ns/pid` isn't the root namespace (inode `0xEFFFFFFC`), as in a container, `-p`, `-c` and self-exclusion PIDs are that namespace's. The prelude then gets the tgid with `bpf_get_ns_current_pid_tgid(dev, ino)` (5.7) instead, which fails for a task whose active namespace is another one (even a child): such a task is never excluded and never matches `-p`. `pid` and the other builtins stay root-namespace IDs.
- **`-c CMD`** is local only: `--host` refuses it and agents refuse a request carrying one (on a traced host it would run as root). The command is forked and held on a pipe until the probes are attached and `BEGIN` has run, then traced like `-p`. A plain command (no shell syntax) is exec'd directly. One with shell syntax runs under `sh -c`, and dash forks even a lone command, so only that shell is traced. One still running when the run stops gets SIGTERM, then SIGKILL after 1s.
- **Self-exclusion:** `session::own_processes()` walks up from this process to the last `sshd*` ancestor, never past one whose parent is init. One tgid comparison per process at the top of every probe (`MAX_EXCLUDED` = 16), named in `Started.excluded`.
- **Busy probes:** `types::busy` warns about known busy tracepoints and functions without a predicate.
- `examples/*.scry` are listed in `EXAMPLES` in `runtime.rs` (a unit test checks it against the folder); the root test `every_example_runs` loads each.

### Probes

- **Tracepoints:** `args` from tracefs `format` files. Integer arrays are `FieldKind::Array`, indexed (`ExprKind::Index`) or copied by `buf()`; BTF arrays and pointers index into a `KernelPlace`. A constant index is checked against the length and becomes an offset. Any other is `places::element_address`: base plus index times size, or 0 when the index isn't below an array's length, so the read gives 0. The verifier refuses an offset from the context it can't bound, and the check evaluates the index separately, so the index in the address is also masked to the length rounded up to a power of two. Tracepoint arrays are then read through `Context` with `Load`, since a direct ctx load needs a constant offset. Syscall tracepoints hold raw 8-byte registers, so width and signedness come from the C type. `char[N]` fields carry stale bytes after the NUL, so codegen masks them. `__data_loc` strings are the ctx pointer plus the masked low 16 bits, read with `bpf_probe_read_kernel_str`.
- **Wildcards** (`*`, `?`) expand in the checker from `Target`. A field must be at the same offset with the same kind in every match. `probe` and `func` become string constants, splitting a block into one program per probe.
- **kprobe/kretprobe:** arguments named from BTF, read from `pt_regs` (`arch`). Arguments on the stack are refused. Wildcards use BTF functions intersected with `available_filter_functions`.
- **Module functions:** `available_filter_functions` says which module a function is in (`NAME [MODULE]`). The module's split BTF continues vmlinux's type IDs and strings, so a split `Btf` refers to its base (`&'static`, read once and leaked, like vmlinux's) rather than copying it. A block uses its module's BTF for every type; a block spanning two modules is checked a probe at a time, since their type IDs overlap. Pair captures of a module's own types become plain numbers. Without module BTF, the function attaches by name with no `args`, and fentry/fexit are refused. With it, `AttachPoint::Function.module` is set, and `runtime/trampoline.rs` loads the fentry/fexit program through raw `bpf(2)`, since aya can't pass `attach_btf_obj_fd`: it finds the module's BTF object by name (`BTF_GET_NEXT_ID`, `GET_FD_BY_ID`, `OBJ_GET_INFO_BY_FD`), puts aya's map fds into the `ld_imm64`s, links callbacks after the program (loading `elf::function_btf` with `BTF_LOAD` for func_info), and attaches with `BPF_RAW_TRACEPOINT_OPEN`; the link fd goes in `Loaded.uprobes`. Attribute structs passed to `bpf(2)` must have no padding: the kernel reads every byte of the size given (uninitialized padding at offset 116, `core_relo_cnt`, made loads fail at random).
- **fentry/fexit:** arguments from the trampoline's u64 slots (read with `Load`, since the verifier refuses arithmetic on a direct ctx load), `retval` after them. aya loads a trampoline per function, so each gets its own program. Blocks with one program per probe are type-checked once per attach point.
- **Struct access:** `->` and `.` on BTF-typed values become `Load { ptr, offset, size }` (one `bpf_probe_read_kernel` per pointer, so NULL reads as 0) or `ReadStr` for `char` arrays. A bitfield (`Location::Bits`) is the smallest load covering it, then a shift and a mask, or a shift up and an arithmetic shift down when signed (little-endian bit order). Codegen needs no BTF. Casts to `(struct NAME *)` work on kernel pointers.
- **uprobe/uretprobe:** `symbols` reads `.symtab`/`.dynsym` and maps addresses to file offsets. `find_binary` takes a path, a program in `PATH`, or `libNAME.so*` from `/etc/ld.so.cache` (glibc's 1.1 format, alone or after the old one; entries for our architecture's flags, the longest matching name), else in the usual library directories. `find_binaries` expands an absolute path with wildcards (`Target::user_binaries`): one directory level at a time, ELF files only, one name per inode, at most `MAX_BINARIES` = 256 files and 100,000 directory entries read. Arguments are untyped `args.arg0..5`, user memory for `str()`.
- **USDT:** `.note.stapsdt` sites attach as uprobes. Arguments are `Location::{Register, Memory, Indexed, Constant}`. An operand naming a variable relative to `%rip` (`-4@72+mp_(%rip)`) becomes `Memory` from the instruction pointer, which the kernel sets to the probe's address before calling uprobe handlers (`handle_swbp`): the symbol's address plus the offset minus the probe's. Symbols come from `.symtab`/`.dynsym`, or else the debug file `/usr/lib/debug/.build-id/XX/REST.debug`, read only when needed (Ubuntu's libc has neither for `mp_`: its symbols are in `libc6-dbgsym` from the ddebs archive, which the VMs don't have, so the root test uses a note of its own). `disp(%base,%index,scale)` becomes `base + index * scale` (`places::element_address`), loaded at `disp`. A probe guarded by a semaphore carries the semaphore's file offset, and `runtime/refcount.rs` opens its uprobe with `perf_event_open` and `ref_ctr_offset` (aya passes that only on its 6.6+ multi-uprobe path), attaching the program with `PERF_EVENT_IOC_SET_BPF`. `Loaded.uprobes` holds those descriptors; dropping them detaches and lowers the semaphore. The checker warns `usdt-semaphore`.
- **profile:** a CPU clock perf event per online CPU, at most 1000 Hz.

### Maps and values

- Keyed aggregates use a preallocated `PERCPU_HASH`, keyless ones a one-entry `PERCPU_ARRAY`, unless something deletes from them (`MapInfo.deleted`): then a one-entry hash under 8 zero bytes, since only a hash delete reaches every CPU. Deleting a histogram entry deletes each bucket key, unrolled. Keys are built in scratch, zeroed first. A failed insert increments `errors[map]`, shown next to the map.
- A map's value kind is fixed by its first use. Key types unify across uses: integer parts become signed if any use is, and string parts take the longest use's length.
- `min`/`max` keep a value and a set flag per CPU; `avg` and `stats` keep sum and count. `hist`, `lhist` and `llhist` add a `u64` bucket to the key. `llhist`'s bucket bounds come from `protocol::LogLinear::bounds`, shared by codegen (a forward-only binary tree of comparisons) and output.
- Plain values (`@m[k] = expr`) are `MapValue::Value` in a shared `HASH`. Reads are `MapRead` (0 if missing), built in their own scratch area (`lookup_base`), one area per level for reads in a read's key (`MAX_READ_DEPTH` = 4). `@n[k] = @n[k] + 1` isn't atomic across CPUs (documented).
- Strings as values (`MapValue::Str { len }`, the longest assigned) are shared like plain values, with the string after the key in scratch for the update. A keyless one is a hash under 8 zero bytes. A read copies whole words from the map's value into the string's space, which the caller zeroed.
- In userspace blocks, `Session::read_maps` replaces each `MapRead` and `HasKey`, innermost first, just before its statement runs: the key is laid out by `maps::encode_key` (integers and strings only) and looked up, and aggregates merge across CPUs as `print()` does. Probes can't read aggregates, since they see only their CPU's part (`bpf_map_lookup_percpu_elem` needs 5.19).
- `self->x` is the map `self->x[tid]`, made by the parser.
- **Tuples** are `Type::Tuple(&'static [Type])`, interned by `Type::tuple` (leaked, one per distinct element list) so `Type` stays `Copy`. Elements are integers and strings, at most `MAX_TUPLE_LEN` = 8, laid out like key parts (`Type::size`). A variable or map assigned tuples in several places takes the widest of them (`Type::widen`), and codegen lays it out by that type (`TypedBlock.var_types`, `MapValue::Tuple`), not by the expression's, so tuples are copied element by element between layouts (`copy_tuple`). A tuple written out for a variable is built at the start of scratch and then copied, since its elements can read the variable. `t.N` of a tuple written out is that element (folded by the checker); otherwise it is `TypedExprKind::Element` of a variable or map read. Maps of tuples are shared hashes with the value built after the key and read through raw `bpf(2)`, like strings (`CompiledMap::is_raw`). In userspace, `Session::read_maps` writes a read tuple out as a `TypedExprKind::Tuple`. Tuples can't be compared, be keys, be kept by pairs or hold tuples; `printf` shows them with `%s`, JSON as arrays.
- `has_key` runs in probes; `len` and `print(@m, N)` in userspace. `clear`, `zero` and `trunc` are one `TypedStmt::Clear` with a `Keep`; `zero` replaces values with `BPF_EXIST`, so nothing a probe deleted comes back. `normalize` divides in `Session::snapshot`, and the snapshot says so (`divided_by`). `printa` registers a format whose arguments are the key's types with the value's inserted at `value_at` (`%@`, else last), and sends each entry as a printf message.
- Hash keys are read through `[u8; N]` dispatch, so keys are capped at `MAX_KEY_SIZE` = 128.
- A `delete` may come above the map's first assignment. The checker goes in order, so the first pass passes over such a delete (`Checker::deferred`), and if there was one, a second pass checks the script again with the first pass's maps (`Checker::later`), which only `delete` looks at.

### Strings and formatted values

- Every string in scratch is zero from its first NUL to the end of its space. String comparison (`compare_strings`, also `strncmp`) relies on this; keep it true for any new string source.
- `Type::Formatted(User | Ipv4 | Time)` is an integer in the kernel, shown as text by `runtime/shown.rs` on the traced host. Allowed as map keys and `printf %s` only, and `strftime()` not as a key.
- `join()` is 16 fixed 64-byte slots joined in userspace; `printf` only.
- `Type::Bytes { len, address }` is bytes copied whole, with nothing masked after a NUL (`TypedExprKind::ReadBytes`, from the tracepoint context or through a pointer). `buf()` makes raw ones (`Value::Bytes`, `%r`, `{"hex": ...}` in JSON); `ntop()` of a 4- or 16-byte array or struct makes addresses, shown as text on the traced host. Map keys and `printf` only.

### Stacks

`bpf_get_stack` into scratch, a 64-bit hash over all 127 words unrolled in the program, top bit set, and the frames saved in a `HASH` map `stacks` under the hash. A key word without the top bit is the errno. A missing hash means the map was full. A `ustack` key is hash then tgid. `runtime/stacks.rs` names frames from `/proc/kallsyms`, and for user stacks from `/proc/PID/maps` and the file's symbols, scanning new processes once a second. Rust and C++ names are demangled.

### Pairs

The feature that sets the tool apart: an interval between two probes, matched by a key, replacing the manual `@start[tid] = nsecs` pattern.

```
pair read[tid] = kprobe:vfs_read with { count = args.count } -> kretprobe:vfs_read
read:end /read.ns > 1000000/ { @us[comm] = hist(read.ns / 1000); }
interval:s:5 { print(open(read)); }
```

- A key on the pair, or one on each side (`kprobe:foo[arg0] -> kprobe:bar[arg1]`). `with { name = expr }` keeps start-side values (integers, strings, typed pointers). Handlers are `NAME:end` blocks reading `NAME.ns` and `NAME.field`. `print(open(NAME))` lists open starts with their ages.
- A key that starts again replaces the old start and is counted (`restarted`); this gives wrong durations for recursion, which `pair nested` (a per-key stack, `MAX_NESTING` = 8, then `too_deep`) fixes. Ends with no start are `unmatched`; at the start of a run they are calls already in progress. A full map refuses and counts `dropped`. Nothing expires by age, because the oldest entries may be the hung operations being looked for.
- Other probes read an open start as `NAME[KEY].field`, `NAME[KEY].ns` and `has_key(NAME[KEY])` (`TypedExprKind::OpenStart`), looked up in a lookup area like a map read; a nested pair's top start, bounds-checked like `nested_pop`. `ExprKind::Index` holds a list of indexes for this.
- Predicates go on the start side only. The end side is refused, since a filtered end would leave its start open.
- Wildcards on both sides warn `ambiguous-pair` unless the key uses `func` or `probe`.
- The checker turns each pair into a start block and an end block, so all probe setup is reused. All handlers share the end program, since the kernel doesn't order programs on one probe. Handlers run only if the end's delete succeeded, so two ends can't both match one start.
- `(dev, sector)` isn't always unique for block I/O (flushes, partial completions); the docs say so.

## Remote mode

```
scry run --host web1 -e '...'
  1. ssh: check architecture, kernel, BTF and privileges
  2. ssh: start a bootstrap, stream this binary to it, exec it as `--agent`
  3. the agent compiles, loads and attaches; script in on stdin, messages out on stdout
  4. the local side formats and prints
```

- **Run the system `ssh`.** Don't use an SSH library. The user's config, keys, jump hosts and cloud tunnels (GCP IAP, AWS Session Manager and similar, through `ProxyCommand`) then work without cloud-specific code.
- `--host NAME` takes anything `ssh` accepts. `--ssh-command '...'` supports wrappers such as `gcloud compute ssh`.
- **Compile on the target**, using its own BTF, so the "no CO-RE" decision still holds.
- **Same architecture only for now.** Check `uname -m` before sending anything, and fail with a clear message.
- **The memfd holds this binary, not the BPF program.** Bytecode loads through `bpf(2)` from process memory.
- **Bootstrap:** a plain shell can't call `memfd_create`. Use Python 3.8+ (`os.memfd_create`, then `os.execve` on the fd). Otherwise fall back to a file in a private temp directory, deleted once the process starts.
- **sudo:** it closes inherited fds by default, so run the whole bootstrap under `sudo -n`. Never prompt for a password over the data stream. No sudo when the SSH user is root.
- **Never request a PTY.** It can corrupt binary data.
- **Blocked memfd:** if `vm.memfd_noexec`, seccomp or a security module prevents it, fall back to the temp file automatically and print a notice naming the reason. Never change the sysctl.
- **Don't hide.** Use a recognizable process name and document how delivery works. Security tools may flag memfd execution, and the answer is transparency, not evasion. `--temp-file` skips memfd for such hosts.
- **Disconnects:** the agent stops when stdin closes, and also when its time limit expires.
- **Feedback loops:** exclude the agent and its own `sshd` session by default. Say so in the output, and allow opting out.
- **Slow links:** drop and count events rather than blocking or buffering without limit.
- **Repeat queries:** use SSH `ControlMaster` so follow-ups skip the tunnel and login.

How it's built:
- **Wire:** a `u32` little-endian length, then a postcard 2.0 value, capped at 4 MiB. `Hello` both ways, one `Request`, then `Reply::{Diagnostic, Plan, Message, Failed, Done}`. The local side escapes all text from the agent and clamps diagnostic spans to its own copy of the script.
- **ssh:** `--ssh-command` is shell code run as `sh -c 'CMD "$@"'`. Our options (`-T`, `ConnectTimeout`, ControlMaster with `ControlPersist=10m`, `ServerAliveInterval=15`) are added only when its first word is `ssh`, and our ControlMaster only if `ssh -G` shows none. Sockets live in `$XDG_RUNTIME_DIR/scry` or `/tmp/scry-UID`, which must be ours and `0700`. Hosts starting with `-` are refused.
- **Preflight:** one `sh` script prints `key=value` lines (arch, kernel, uid, BTF, `sudo -n`, Python, `memfd_noexec`, a usable temp dir). It runs in the foreground so ssh can prompt, and opens the master the agent reuses.
- **Bootstrap:** Python reads exactly N bytes into a memfd (`MFD_EXEC` when the sysctl exists) and execs it, else copies to a temp file; without Python, `sh` with `head -c`. Nothing more is sent until the agent's hello. `agent --remove PATH` deletes the copy at start. Remote scripts go in single quotes, so they must hold no `'` or `\`. A dynamically linked local build is refused.
- **Stopping:** the local side blocks stop signals before starting any thread, then forwards the first as `Control::Stop` and gives up on the second. It sends `Control::Ping` every 5s. The agent stops after 30s without hearing anything (`StopReason::Disconnected`), and `_exit`s 10s later if still stuck.
- **Slow links:** replies go through a bounded queue (1024) to a writer thread. Printf events are dropped when it is full and counted; other replies wait.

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
- **Never lose data silently.** Count failed map updates, dropped ring buffer events and unmatched pairs, and print those counts next to the results they affect.

How it's built:
- **Plan hash** (`approval`): SHA-256 over length-prefixed fields (a version tag, currently `scry plan v3`: script, arguments, every limit, `-p`, `-c`, `include_self`, the expanded probes, and the target's hostname, kernel release and machine), shown as 16 hex digits and computed on the target. `--approved` recomputes it and refuses with `plan-changed` before loading anything, without printing the new hash.
- **Run log** (`runlog`): JSON Lines in `$XDG_STATE_HOME/scry/runs.jsonl` (else `~/.local/state/...`), directory `0700`, file `0600`, opened with `O_NOFOLLOW`, refused if owned by someone else. Only `run` is logged: a `start` line and an `end` line with the same `id`. If it can't be written, the run goes on with a notice.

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

Conventions in `codegen/lower.rs`:
- One program per block (`p0`, `p1`, ...), with its `bpf_loop` callbacks (`pN_loopM`) in `.text`, sharing maps `m0..`, `errors`, `scratch`, `start` (run start time for `elapsed`), `stacks`, `pairN` and the ring buffer.
- `r6` holds ctx, `r7` points to scratch, and `r8`/`r9` are used by nested pairs. The update slot is 16 bytes at `r10-24`; expression temps start at `r10-32` (`expression-too-complex` past that).
- Scratch holds the key/record area, the lookup area, pair state, then variables (at most `MAX_VAR_BYTES` = 4 KiB per block).
- `errors` holds one failed-update counter per map, then lost ring buffer events, then pair counters (`PAIR_COUNTERS` per pair), then loops stopped at their most passes.
- Jumps only go forward, except a loop's jump back to its top. The kernel rejects unreachable code, so the checker leaves out statements after an unconditional `exit()` or `break` (with an `unreachable-code` warning, after checking them), and a loop whose body always leaves gets no jump back.
- Ring buffer records are a `u32` kind, a `u32` format index (or map or pair index for `RECORD_PRINT`, `RECORD_CLEAR`, `RECORD_PRINT_OPEN`: userspace does those as a userspace block would, checking the index), then arguments laid out like keys, sent with `BPF_RB_NO_WAKEUP` to a 256 KiB ring polled every 100ms.
- `BpfHelperFunction` is the observe-only allowlist. Add a helper only in the same change as the code that emits it. Don't add helpers the kernel refuses in tracing programs (spin locks), or helpers newer than 5.8 without a fallback.

## Platform

- Kernel 5.8 or later with BTF enabled. 5.8 brings the ring buffer, `CAP_BPF` and `CAP_PERFMON`.
- Architectures: x86_64 and aarch64. Register and calling-convention details belong in `arch`.
- Don't assume 4 KiB pages. Apple Silicon kernels commonly use 16 KiB, and ring buffer sizes must be a power-of-two multiple of the page size.
- Development is on NixOS. Provide a `flake.nix` with a dev shell and a static package. Don't suggest apt or dnf on the host, and don't assume `/usr/bin` paths.

## Commands

The dev shell comes from `flake.nix` (nixpkgs Rust, no overlay). `.envrc` loads it through direnv: run `direnv allow` once, or use `nix develop`.

```sh
cargo build
cargo test                  # must pass without root
cargo clippy --all-targets -- -D warnings
cargo fmt
nix build .#static          # static musl release binary in result/bin/scry
nix build .#static-aarch64  # cross-built for arm64 (from x86_64)
nix flake check             # build + tests, clippy, fmt and the tree-sitter grammar, as CI will run them
just tree-sitter            # regenerate the tree-sitter grammar, test it, parse the examples
just vm-test VM             # root tests in a Lima VM, for its architecture
just itest VM               # integration tests against a Lima VM
just vm-run VM 5s 'SCRIPT'  # run a script in a VM
just vm-example VM NAME 10s # run an example in a VM
```

The dev shell's rustc has no musl target, so `cargo build --target ...-musl` won't work there. Use `nix build .#static`. It uses nixpkgs' `pkgsStatic` toolchain from the binary cache; the aarch64 build uses `pkgsCross.aarch64-multiplatform-musl.pkgsStatic`, which builds only the cross rustc locally.

Build as a normal user and use `sudo` only to run the finished binary. Never run `sudo cargo`.

**Test VMs** (`lima/`, no host mounts): `ubuntu-22` (x86_64, Ubuntu 22.04, kernel 5.15), `ubuntu-24` (x86_64, Ubuntu 24.04, kernel 6.8), `ubuntu-26` (x86_64, Ubuntu 26.04, kernel pinned to 7.0.0-34-generic, which doesn't lose syscall entry events) and `ubuntu-26-arm64` (the same, emulated with qemu, slow). `just vm-create VM` creates one and boots it twice, the second time on the pinned kernel; `just vm-start VM` starts it. Run only one at a time: `just vm-stop` the running one before starting another. Don't touch other Lima VMs, such as `aarch64vm`.

## Testing

- **Unit tests:** parser, type checker (with `FakeTarget` and fake BTF), instruction encoding, protocol, output.
- **Snapshot tests:** script in, `llvm-objdump`-style disassembly out (`codegen/lower.rs`).
- **Root tests:** `#[ignore]` tests in `runtime.rs` load programs into a real kernel. Run them with `just vm-test VM` on each VM.
- **Integration tests:** `tests/integration` (nushell, `just itest VM`). The language, every probe kind and the commands run on the VM with `--json`, using workloads started by `-c`. Remote mode runs from the host over SSH (delivery fallbacks, root, disconnects, cleanup after `kill -9`). Every test checks nothing is left on the VM. See `tests/integration/README.md`. Write tests against an x86_64 VM first.

A codegen change isn't finished until its output has passed the real verifier, on the x86_64 VM at least. If you can't run privileged tests, say so and give me the exact command to run. Never claim that untested codegen works.

When the verifier rejects a program, read the full log and explain the cause before changing any code.

Testing pitfalls:
- The nix build sandbox has no `/sys`, so unit tests must not read `/sys/devices/system/cpu/possible` or tracefs.
- On musl `pthread_t` is a pointer (not `Send`), and naming `libc::time_t` is deprecated. Only the static test build catches these, so run `just vm-test` before committing runtime changes.
- libtest with `--test-threads=1` runs tests on the main thread, so a test's `comm` is the binary name. Read `/proc/thread-self/comm`.
- Root tests that wait a fixed time for a workload fail on the emulated arm64 VM, where loading is slow. Let the workload run until the run ends.
- In integration tests, quote numbers and durations passed as arguments, and remember that `-c` with shell syntax traces only the shell.

## Findings

aya 0.16.0, aya-obj 0.6.0, object 0.40.0:
- aya 0.16 needs Rust 1.98 or newer, and depends on object 0.40 with `write` enabled. Use 0.40, not 0.41.
- aya-obj finds programs in executable sections named like `tracepoint/...`, one per `SymbolKind::Text` symbol with a non-zero size. Legacy maps go in a `maps` section, one `SymbolKind::Data` symbol per map, holding a `bpf_map_def` of at least 20 bytes. The license goes in a `license` section. No `.BTF` section is needed.
- Map relocations: aya only checks the target symbol. Use `R_BPF_64_64` on the `ld_imm64`. object writes BPF relocations as REL with the addend in the section data, so the addend must always be 0.
- aya raises `RLIMIT_MEMLOCK` to unlimited on EPERM before 5.11. We raise it first by what the run needs (`runtime/memlock.rs`), so it stays bounded unless that isn't enough.
- aya's typed maps need key sizes known at compile time, so the runtime dispatches on key size. Pair maps and maps of strings, with varying value sizes, use raw `bpf(2)` (`runtime/raw.rs`).
- aya-obj's BTF internals are crate-private, hence our own `btf`.
- Callbacks: an `ld_imm64` with an `R_BPF_64_64` relocation to a `Text` symbol in `.text` makes aya-obj link that function after the program's instructions and set `BPF_PSEUDO_FUNC` with the relative offset (`Insn::LoadFunc`). The kernel requires BTF func_info for a program passing a callback ("missing btf func_info"), and a static FUNC for the callback, so with callbacks `elf.rs` writes a minimal `.BTF` (`long`, `void *`, one FUNC for programs and one for callbacks) and a `.BTF.ext` with func_info for every program section and `.text`; aya-obj refuses to link a function whose func_info presence differs from the program's (`FunctionInfoMismatch`). Without callbacks no BTF is written.

Kernel:
- Some stable kernels (Ubuntu's 7.0 from 7.0.0-38, 7.1.6 on) carry a bad backport of "tracing: perf: Fix stale head for perf syscall tracing": BPF programs on `syscalls:sys_enter_*` events that read user memory (those with a `__data_loc ... __NAME_val` field, such as openat, write, execve, but not read or close) run on CPU 0 only. `runtime/syscall_entry.rs` tests for it, attaching a probe on `sys_enter_openat` filtered to its own thread and calling `openat` on each allowed CPU; `run` does this before attaching a script with such a tracepoint and sends `Message::Warning` (`syscall-entry-cpus`), which output repeats after the results, and `doctor` reports it. The test VMs pin 7.0.0-34.
- Per-CPU hash elements are reused after `delete`. Kernels before "bpf: Zero-fill re-used per-cpu map element" (5.10, backported to some stable kernels) leave other CPUs' old values, so counts after a delete can be too high. `doctor` warns on 5.8 and 5.9.
- Tracepoint links are tied to file descriptors, so they detach when the process exits.
- fentry needs 5.5 on x86_64 and 6.0 on arm64. ENOTSUPP (524) at load becomes a clear error.
- User strings read at syscall entry can come back empty if the page isn't faulted in yet.
- Debian's and Ubuntu's dash forks even a lone command given to `sh -c`.

Test environment:
- Lima's ssh config has a fixed `ControlPath` without the user, so `root@host` silently reuses the Lima user's master. Use `-o ControlPath=none`. (Ours uses `%C`.)

## Reference projects

- ply, https://github.com/iovisor/ply: simple codegen without LLVM, closest in spirit
- DTrace for Linux, https://github.com/oracle/dtrace: D compiled to BPF, linked with precompiled BPF functions
- bpftrace, https://github.com/bpftrace/bpftrace: language and semantics
- Aya, https://github.com/aya-rs/aya: we use 0.16.0. Check the current version and its docs rather than relying on memory, because the API changes between releases.

## TODO

Pick from this list rather than doing it in order. Leave out anything that only exists for compatibility. Never, by design (observe only): `system()`, `signal()`, `override()`, `cat()` of arbitrary files, DTrace destructive actions (`-w`).

### Tool examples

The target-specific scripts in `examples/tools/` are separate from the portable top-level `EXAMPLES` list.

- [ ] Carry stack keys across pairs so `biostacks` can group completion latency by the issuing stack.
- [ ] Support safe periodic reads of named kernel globals such as `avenrun` for `loads`.
- [ ] Read typed user structures for the requested sleep time in `naptime`.
- [ ] Resolve syscall IDs by target ABI in `syscount`.
- [ ] Symbolize individual user addresses for the thread entry point in `threadsnoop`.
- [ ] Support runtime lengths with a fixed upper bound in `buf()` for `undump`.

### Probes
- [ ] Names for user stacks of processes that exit within a second: `BPF_F_USER_BUILD_ID` and lookup by build ID.
- [ ] `interval` (and maybe `BEGIN`/`END`) as perf-event programs in the kernel, if userspace timing proves limiting.

### Remote and hosts
- [ ] Several hosts at once.
- [ ] Sending to a different architecture (would need both builds, perhaps embedded or fetched).
- [ ] Kubernetes nodes, and hosts without `sshd`.
- [ ] Shortcuts such as `gcp://`.
- [ ] Remote `doctor` without root or `sudo -n`, to explain what's missing (the preflight refuses now).

### Editors
- [ ] A TextMate grammar (VS Code, Sublime, `bat`, Shiki), and later GitHub Linguist, which needs the language in a few hundred repositories.
- [ ] A language server: diagnostics as you type from the checker, and probe completion and argument types from the host's BTF and tracefs. Decide what it can check without root, and whether it belongs in the main binary.

### Quality and release
- [ ] CI: run `nix flake check` on every push, and the VM tests where a runner allows KVM.
- [ ] Kernel matrix: VM tests on 5.8 itself (the oldest supported; the oldest test VM is 5.15) and on a 16 KiB page arm64 kernel.
- [ ] Integration tests of remote mode on arm64, which need an arm64 machine to run from.
- [ ] Fuzz the lexer, parser and checker: scripts may come from an AI agent, so they must never panic or hang.
- [ ] Measure probe overhead (per event, per map update, per ring buffer record) to ground the busy-probe warnings and docs.
- [ ] Split the largest files: root tests out of `runtime.rs`, and `codegen/lower.rs` and `types/mod.rs` by feature.
- [ ] Releases: a version in `--version` and the protocol hello, static binaries for both architectures with checksums.

### Ideas that set it apart
Don't build these yet, but avoid designs that rule them out:
- [ ] Exemplars: keep the stack and arguments of the slowest events per histogram bucket.
- [ ] A richer userspace stage with floats, joins and percentiles.
- [ ] Export to Arrow/Parquet, Perfetto or OpenTelemetry.
