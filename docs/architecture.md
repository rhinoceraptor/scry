# How scry works

The [language reference](language.md) describes script behavior. See
[eBPF implementation notes](ebpf.md) for the verifier, loop budgets, data
layouts, ELF loading and kernel differences.

```
script -> lexer/parser -> AST -> type check (BTF, tracefs, ELF symbols) -> typed script
       -> IR (BPF instructions, symbolic labels, spans) -> eBPF bytecode
       -> in-memory ELF -> aya::Ebpf::load(&bytes) -> attach
       -> read maps / ring buffer -> protocol messages -> format and print
```

One crate. `syntax`, `types`, `ir` and `codegen` work without root and without loading anything, so they are unit tested. `runtime` and `output` communicate only through `protocol`: locally a function call, remotely the same messages over SSH.

## Decisions and why

- Use `aya` (userspace) only. `aya-ebpf` is compiled ahead of time by rustc and LLVM, so it can't compile user scripts at runtime.
- Generate our own bytecode. Naive codegen that spills values to the stack is fine. Don't write an optimizer or a clever register allocator without a measured need.
- Hand Aya an in-memory ELF built with the `object` crate. Aya's loader expects an ELF, and this keeps its map relocation and attach code. If it gets too awkward, the fallback is calling `bpf(2)` directly. Keep this behind the `elf`/`runtime` boundary so it can be swapped.
- No CO-RE relocations. We compile on the machine being traced, so read field offsets from `/sys/kernel/btf/vmlinux` and hardcode them.
- No C headers or `#include`. Kernel types come from BTF only.
- Aggregate in the kernel with per-CPU maps, and merge across CPUs in userspace.
- `printf` formats in userspace. The kernel side sends a format ID and raw arguments over a ring buffer.
- Flame graphs are drawn by our own SVG writer (`flamegraph`). inferno, the Rust port of `flamegraph.pl`, is CDDL-1.0, which would need its notice and source offer shipped with every binary. Don't read or translate `flamegraph.pl` either: it is CDDL too.
- The tool is MPL-2.0. Generated programs declare `"Dual MPL/GPL"`. The kernel only allows GPL-only helpers, such as `bpf_probe_read_kernel` and the ring buffer helpers, when the program's `license` section holds one of the exact strings in `include/linux/license.h`. Plain `"MPL-2.0"` isn't on that list, but `"Dual MPL/GPL"` is, and it matches the tool's license. Document which string we embed and why. Dependencies must stay compatible with MPL-2.0, such as MIT or Apache-2.0. Never copy GPL code (for example ply) into the tree.

## Source map

Paths are relative to [src](../src/).

| Module | Job |
|---|---|
| `main.rs` | CLI, request construction and local or remote dispatch |
| `syntax/` | Lexer, parser (hand-written recursive descent plus Pratt), AST, spans, diagnostics |
| `input` | Script from `-e`, a file, `-` or piped stdin (1 MiB cap) |
| `types/` | Type checker: `mod` (expressions, maps, statements), `probes` (attach points, per-probe splitting), `pairs`, `places` (BTF struct access), `tracepoint` (format parsing), `target` (`Target` trait, `LocalTarget`; `FakeTarget` in tests), `host` (functions the traced host answers, such as `kaddr()` and `ksym()`), `pattern` (globs), `busy` (busy-probe warnings), `events` (software and hardware events), `evaluate` (constant and userspace evaluation), `tests` |
| `btf` | Our own BTF reader for `/sys/kernel/btf/vmlinux` |
| `symbols`, `usdt` | ELF function symbols for uprobes; `.note.stapsdt` parsing |
| `instructions` | Whether an address in a program starts an instruction, for uprobes inside functions |
| `kallsyms`, `addresses` | Kernel symbols by address and name; the address of a program's symbol in a process |
| `cgroups`, `names` | Cgroup IDs and paths; what error and signal numbers mean |
| `arch` | `pt_regs` offsets and register names for x86_64 and aarch64 |
| `ir` | Instructions with symbolic labels and a span each; `finish()` resolves jumps |
| `codegen/` | `insn` (encoding, helper allowlist, disassembler), `lower` (typed script to programs), `validate` (independent check of the encoded bytecode before loading), `mod` (`Compiled`, map definitions) |
| `elf` | In-memory ELF object for aya |
| `format`, `timefmt` | `printf` format parsing (checker and output share it); our own strftime subset |
| `runtime.rs`, `runtime/` | Load, attach, run loop, limits; `maps` (reading and decoding), `stacks` (symbolization), `raw` (maps with values of varying size, through `bpf(2)`), `shown` (values shown as text), `command` (`-c`), `signals`, `memlock`, `syscall_entry` (per-CPU check), `trampoline` (module BTF), `refcount` (USDT). Emits messages, never prints |
| `protocol/` | Versioned messages; `wire`: postcard frames for remote mode |
| `output` | Human text, JSON Lines or folded stacks (`folded`) from messages; escapes traced text; keeps several hosts apart (`hosts`) |
| `flamegraph` | The `flamegraph` command's script, and the SVG it draws from folded stacks |
| `session` | Runs one `Request` (run, check, probes, doctor) for both local runs and the agent |
| `remote/` | `ssh` (command line, ControlMaster), `preflight`, `bootstrap` (memfd or temp file), `agent` (both ends of the link), `many` (several hosts at once) |
| `imports` | Finds and reads the files a script imports |
| `approval`, `runlog` | Plan hash for `--approved`; the local run log |
| `probes`, `doctor` | The `probes` and `doctor` commands |

## Parser and checker

- Hand-written parser, no parser crates. The parser drives the lexer: `next_token()` for ordinary tokens, `probe_spec()` only where a probe can start, so probe names need no lexer modes. A predicate's closing `/` is the one followed by `{`. Nesting is capped at 64.
- Probe groups and filters are expanded by the parser: `probeset NAME = ...` becomes its probes wherever the name is used as a probe, and `filter NAME = expr` becomes its expression (with the declaration's spans) in predicates, so the checker and codegen never see them. They, macros and pairs share one namespace, declared above use. A filter's expression ends where the next item starts, so the parser rewinds the lexer to read that token again as a probe. A block mixing kinds of probes is checked once per kind.
- Imports are resolved by the client (`imports`), so an agent never opens files a script names. `parser::next_import` parses until it comes to an import the `Source` has no file for; the client reads that file, adds it and parses again. No file is imported twice, so files are kept in the order the parser comes to them, with no table of which import means which file. `Request.imports` carries them, `Span::file` says which one a span is in (JSON errors name it as `source`), and `ProbeBlock::order` and `Pair::order` keep blocks in the order they come in across files. Paths are checked as given and with links followed: a world-writable directory is refused, unless it is sticky and the entry in it is a directory owned by the user or root.
- Macros are expanded by the parser too (`syntax/macros.rs`), on the syntax tree rather than on tokens, so an argument can't change how the macro reads. A use's statements go before the statement holding it (`Parser::before`), and its value takes its place; where something may not run, `before` is `None` and only macros that just give a value are allowed. The macro's own variables are renamed `NAME#N`, and `shown_var` takes the `#N` off in messages. Copies count against `MAX_EXPANSION` with filters', by syntax tree nodes, arguments included. `Span::expansion` numbers each use, so `macros::explain` can add "in macro `m`, used on line N" to errors, the verifier's included. It isn't serialized: the process that parsed the script adds the notes.
- Diagnostics are data: a stable kebab-case `Code`, a byte `Span`, a message and notes. `render()` is separate, so `--json` reuses them. Error codes are part of the JSON interface; don't rename them.
- Signedness: each value keeps its own, and signed wins when they mix. Tracepoint fields keep their declared signedness, `pid`/`tid`/counts are unsigned, literals are signed (unsigned past `i64::MAX`). Shifts follow the left side. Signed `/` and `%` are emulated, since `sdiv` needs 6.6.

## Probe resolution

### Tracepoints

- Tracepoints: `args` from tracefs `format` files. Integer arrays are `FieldKind::Array`, indexed (`ExprKind::Index`) or copied by `buf()`; BTF arrays and pointers index into a `KernelPlace`. A constant index is checked against the length and becomes an offset. Any other is `places::element_address`: base plus index times size, or 0 when the index isn't below an array's length, so the read gives 0. The verifier refuses an offset from the context it can't bound, and the check evaluates the index separately, so the index in the address is also masked to the length rounded up to a power of two. Tracepoint arrays are then read through `Context` with `Load`, since a direct ctx load needs a constant offset. Syscall tracepoints hold raw 8-byte registers, so width and signedness come from the C type. `char[N]` fields carry stale bytes after the NUL, so codegen masks them. `__data_loc` strings are the ctx pointer plus the masked low 16 bits, read with `bpf_probe_read_kernel_str`.
- Wildcards (`*`, `?`) expand in the checker from `Target`. A field must be at the same offset with the same kind in every match. `probe` and `func` become string constants, splitting a block into one program per probe.

- Raw tracepoints are `tp_btf` programs. `btf_trace_NAME`, a typedef of a pointer to a function, has the type ID the kernel wants and the argument types, but BTF has no parameter names for it, so those come from `__traceiter_NAME` (5.10). The first parameter is the tracepoint's own data and isn't in the context, whose slots are read like a trampoline's. A module's tracepoints are found by searching the raw bytes of each module's BTF for the name, and loaded by `runtime/trampoline.rs`. They aren't among the kinds wildcards match in `scry probes`.
- Iterators (`types/iterators.rs`) are BPF iterators, which `Session::run_iterators` reads to their end after `BEGIN`, never pinned. Their arguments come from `struct bpf_iter__NAME`. Output goes through the ring buffer like any probe's, and the iterator's own output is only for pacing: the program writes one byte to it per object with `bpf_seq_write`, and scry reads 64 bytes at a time, or one if the script uses the ring buffer, then drains it and checks signals and limits. Without that, one read goes through up to a million objects and overflows the ring buffer. `bpf_seq_write` is on the allowlist because it only writes to the reader's own buffer. The current task is scry, so builtins about it and user memory are refused, self-exclusion is skipped, and `-p` compares `args.task->tgid`, which can't work from another PID namespace and is refused there.

### Kernel functions and types

- kprobe/kretprobe: arguments named from BTF, read from `pt_regs` (`arch`). Arguments on the stack are refused. Wildcards use BTF functions intersected with `available_filter_functions`.
- fentry/fexit: arguments from the trampoline's u64 slots (read with `Load`, since the verifier refuses arithmetic on a direct ctx load), `retval` after them. aya loads a trampoline per function, so each gets its own program. Blocks with one program per probe are type-checked once per attach point.
- Struct access: `->` and `.` on BTF-typed values become `Load { ptr, offset, size }` (one `bpf_probe_read_kernel` per pointer, so NULL reads as 0) or `ReadStr` for `char` arrays. A bitfield (`Location::Bits`) is the smallest load covering it, then a shift and a mask, or a shift up and an arithmetic shift down when signed (little-endian bit order). Codegen needs no BTF. Casts to `(struct NAME *)` work on kernel pointers.
- Module functions: `available_filter_functions` says which module a function is in (`NAME [MODULE]`). The module's split BTF continues vmlinux's type IDs and strings, so a split `Btf` refers to its base (`&'static`, read once and leaked, like vmlinux's) rather than copying it. A block uses its module's BTF for every type; a block spanning two modules is checked a probe at a time, since their type IDs overlap. Pair captures of a module's own types become plain numbers. Without module BTF, the function attaches by name with no `args`, and fentry/fexit are refused. With it, `AttachPoint::Function.module` is set, and `runtime/trampoline.rs` loads the fentry/fexit program through raw `bpf(2)`, since aya can't pass `attach_btf_obj_fd`: it finds the module's BTF object by name (`BTF_GET_NEXT_ID`, `GET_FD_BY_ID`, `OBJ_GET_INFO_BY_FD`), puts aya's map fds into the `ld_imm64`s, links callbacks after the program (loading `elf::function_btf` with `BTF_LOAD` for func_info), and attaches with `BPF_RAW_TRACEPOINT_OPEN`; the link fd goes in `Loaded.uprobes`. Attribute structs passed to `bpf(2)` must have no padding: the kernel reads every byte of the size given (uninitialized padding at offset 116, `core_relo_cnt`, made loads fail at random). `kprobe:MODULE:FUNC` is checked against the module's BTF, else `Target::functions_in`. A kprobe attaches as `MODULE:FUNC`, falling back to the plain name on ENOENT: some kernels since 6.6 count symbols with the whole string as the name, and those refuse an ambiguous plain name (EADDRNOTAVAIL) rather than pick one.
- BPF programs (`fentry:bpf:NAME`): `runtime/programs.rs` lists loaded programs (`PROG_GET_NEXT_ID`), and names their functions from func_info and the program's own BTF. The attach point holds the program ID and the function's type ID, so `check`, the plan hash and the run agree on which program it is, and approval ends when the program is loaded again. It loads like a module function, with the program's descriptor in `attach_btf_obj_fd`, which is a union with `attach_prog_fd`. No `args` or `retval`: when a function's BTF doesn't match what the verifier saw (`func_info_aux.unreliable`), the trampoline passes five registers rather than the BTF's arguments, and userspace can't tell.
- Host functions (`types/host.rs`): `kaddr()` is a constant read from `/proc/kallsyms` while checking, through `Target`, refused when several symbols share the name. `ksym()` stays an address until the host shows it, from a table that has variables as well as functions; stack frames are named from functions only. `cgroupid()` is the inode from `stat` of the cgroup v2 directory. `cgroup_path()` asks the kernel for the path by ID (`open_by_handle_at` with a kernfs handle), rather than walking `/sys/fs/cgroup`, which can hold tens of thousands of cgroups. `uaddr()` (`addresses.rs`) is the file's own address for an `ET_EXEC` program, else that plus the load address of the `-p` process, from its executable mapping of the file. A `-c` command hasn't run its program when the script is checked, so it doesn't count. Constants are found again by each run, so an approved plan still holds after a reboot moves them.

### User functions and CPU sampling

- uprobe/uretprobe: `symbols` reads `.symtab`/`.dynsym` and maps addresses to file offsets. `find_binary` takes a path, a program in `PATH`, or `libNAME.so*` from `/etc/ld.so.cache` (glibc's 1.1 format, alone or after the old one; entries for our architecture's flags, the longest matching name), else in the usual library directories. `find_binaries` expands an absolute path with wildcards (`Target::user_binaries`): one directory level at a time, ELF files only, one name per inode, at most `MAX_BINARIES` = 256 files and 100,000 directory entries read. Arguments are untyped `args.arg0..5`, user memory for `str()`.
- Offsets: `kprobe:FUNC+OFFSET` is checked against the distance to the next symbol in `/proc/kallsyms`, and the kernel decodes the function itself to refuse an offset inside an instruction (EILSEQ). It doesn't do that for uprobes on x86_64: it writes the breakpoint wherever it is told, which in the middle of an instruction corrupts the program. So for `uprobe:BIN:FUNC+OFFSET` and `uprobe:BIN:0xADDR`, `instructions` decodes from the function's start (iced-x86's decoder, pure Rust) and refuses anything else. The start is the last symbol or `.eh_frame_hdr` entry before the address, so stripped files work too; with neither, the probe is refused rather than attached with a warning. An address is the file's own, as `objdump` shows it. `args` is refused past the start, but `reg()` works.
- USDT: `.note.stapsdt` sites attach as uprobes. Arguments are `Location::{Register, Memory, Indexed, Constant}`. An operand naming a variable relative to `%rip` (`-4@72+mp_(%rip)`) becomes `Memory` from the instruction pointer, which the kernel sets to the probe's address before calling uprobe handlers (`handle_swbp`): the symbol's address plus the offset minus the probe's. Symbols come from `.symtab`/`.dynsym`, or else the debug file `/usr/lib/debug/.build-id/XX/REST.debug`, read only when needed (Ubuntu's libc has neither for `mp_`: its symbols are in `libc6-dbgsym` from the ddebs archive, which the VMs don't have, so the root test uses a note of its own). `disp(%base,%index,scale)` becomes `base + index * scale` (`places::element_address`), loaded at `disp`. A probe guarded by a semaphore carries the semaphore's file offset, and `runtime/refcount.rs` opens its uprobe with `perf_event_open` and `ref_ctr_offset` (aya passes that only on its 6.6+ multi-uprobe path), attaching the program with `PERF_EVENT_IOC_SET_BPF`. `Loaded.uprobes` holds those descriptors; dropping them detaches and lowers the semaphore. The checker warns `usdt-semaphore`.
- profile: a CPU clock perf event per online CPU, at most 1000 Hz.
- software and hardware (`types/events.rs`): the same, with the event's number and a period. They are left out of the kinds that wildcards match in `scry probes`, where `s*:*` means tracepoint categories. A missing event is only known when the probe attaches (ENOENT, or EOPNOTSUPP on arm64), so `check` can't report it.

## Pairs

See [pair syntax](language.md#pairs). The checker lowers each pair to a start
block and an end block. All handlers share the same end program because the
kernel doesn't order programs on one probe. A successful delete gates the
handlers so two ends can't claim the same start.

- A key that starts again replaces the old start and is counted (`restarted`); this gives wrong durations for recursion, which `pair nested` (a per-key stack, `MAX_NESTING` = 8, then `too_deep`) fixes. Ends with no start are `unmatched`; at the start of a run they are calls already in progress. A full map refuses and counts `dropped`. Nothing expires by age, because the oldest entries may be the hung operations being looked for.
- Other probes read an open start as `NAME[KEY].field`, `NAME[KEY].ns` and `has_key(NAME[KEY])` (`TypedExprKind::OpenStart`), looked up in a lookup area like a map read; a nested pair's top start, bounds-checked like `nested_pop`. `ExprKind::Index` holds a list of indexes for this.
- Predicates go on the start side only. The end side is refused, since a filtered end would leave its start open.
- Wildcards on both sides warn `ambiguous-pair` unless the key uses `func` or `probe`.
- `(dev, sector)` isn't always unique for block I/O (flushes, partial completions); the docs say so.

## Runtime

- `BEGIN`, `END` and `interval` run in userspace, without locking that in. `printf`, `print`, `clear` and `exit` are actions with one meaning; userspace blocks perform them directly, kernel probes send them as ring buffer records. Where an `interval` block runs is a compiler decision, so a perf-event version can come later without changing what scripts mean.
- How a run stops (`StopReason`): time limit, nothing to trace, signal, `exit()`, event limit, lost link, or the `-c` command exiting.
- `-p PID`: one `tgid != pid` exit at the top of every probe. Busy-probe warnings are skipped.
- PID namespaces: when `/proc/self/ns/pid` isn't the root namespace (inode `0xEFFFFFFC`), as in a container, `-p`, `-c` and self-exclusion PIDs are that namespace's. The prelude then gets the tgid with `bpf_get_ns_current_pid_tgid(dev, ino)` (5.7) instead, which fails for a task whose active namespace is another one (even a child): such a task is never excluded and never matches `-p`. `pid` and the other builtins stay root-namespace IDs.
- `-c CMD` is local only: `--host` refuses it and agents refuse a request carrying one (on a traced host it would run as root). The command is forked and held on a pipe until the probes are attached and `BEGIN` has run, then traced like `-p`. A plain command (no shell syntax) is exec'd directly. One with shell syntax runs under `sh -c`, and dash forks even a lone command, so only that shell is traced. One still running when the run stops gets SIGTERM, then SIGKILL after 1s.
- Self-exclusion: `session::own_processes()` walks up from this process to the last `sshd*` ancestor, never past one whose parent is init. One tgid comparison per process at the top of every probe (`MAX_EXCLUDED` = 16), named in `Started.excluded`.
- Busy probes: `types::busy` warns about known busy tracepoints and functions without a predicate.
- Detaching many probes is slow (about 50ms per tracepoint, serialized in the kernel; threads didn't help). With 20 or more probes (`STOP_FLAG_PROBES`), every program first checks a one-entry array `stopped` and does nothing once it is set (an array lookup per event). When the run stops, the runtime sets it, waits 20ms for programs already running, drains the ring buffer, runs `END` and sends the results, then sends `Message::Detaching` and detaches. With fewer probes it detaches first, which is quick.

## Safety and output

- `check` compiles on the target, including over SSH. It reports the plan and loads no BPF programs. A remote check still sends the binary. Make both facts clear in output.
- `--approved` detects changes to a checked plan. Anyone can copy its hash. Human approval belongs in the caller's permission prompt. Document that teams should approve production tracing in advance.
- Plan hash (`approval`): SHA-256 over length-prefixed fields (a version tag, currently `scry plan v4`: script, imported files, arguments, every limit, `-p`, `-c`, `include_self`, the expanded probes, and the target's hostname, kernel release and machine), shown as 16 hex digits and computed on the target. `--approved` recomputes it and refuses with `plan-changed` before loading anything, without printing the new hash.
- Run log (`runlog`): JSON Lines in `$XDG_STATE_HOME/scry/runs.jsonl` (else `~/.local/state/...`), directory `0700`, file `0600`, opened with `O_NOFOLLOW`, refused if owned by someone else. Only `run` is logged: a `start` line and an `end` line with the same `id`. If it can't be written, the run goes on with a notice.
- Keep trace output out of the log. Treat it as untrusted data, escape control characters, and keep traced values in separate JSON fields. Never use it to authorize a later run.
- Folded output parses the frame text the runtime writes (`name+0x1f`, `name+0x1f [module]`, `name+0x1f (/path)`, `0x7f12 (/path)`, each after 16 hex digits with `kstack(perf)`, or only those with `kstack(raw)`) to keep only the function's name, so stacks that differ in offsets add up. A change to frame text in `runtime/stacks.rs` needs the same change in `output/folded.rs`.
- Flame graph SVGs put traced names only in escaped text and attributes. Their zoom script sets names only through `textContent`.
- Count and report failed updates, lost and dropped events, truncated loops and unmatched pairs with the affected results.
- Preserve stable diagnostic codes and versioned JSON. The remote protocol's version is the package's, from `Cargo.toml`: both sides must be the same version, and it isn't bumped for protocol changes until scry has users. Strings travel as raw bytes until `output` escapes them.

## Remote transport

See [remote mode](remote.md) for the delivery sequence, cleanup guarantees,
approval and host requirements.

- Use the system `ssh` so the user's config, keys, jump hosts and proxy commands work. Never request a PTY on the binary stream.
- ssh: `--ssh-command` is shell code run as `sh -c 'CMD "$@"'`. Our options (`-T`, `ConnectTimeout`, ControlMaster with `ControlPersist=10m`, `ServerAliveInterval=15`) are added only when its first word is `ssh`, and our ControlMaster only if `ssh -G` shows none. Sockets live in `$XDG_RUNTIME_DIR/scry` or `/tmp/scry-UID`, which must be ours and `0700`. Hosts starting with `-` are refused.
- Preflight: one `sh` script prints `key=value` lines (arch, kernel, uid, BTF, sudo with or without a password, Python, `memfd_noexec`, a usable temp dir). It runs in the foreground so ssh can prompt, and opens the master the agent reuses.
- Check architecture before transfer. The bootstrap runs under `sudo -n` unless already root, or `sudo -S -p MARKER` when sudo wants a password. Starting it under sudo avoids losing inherited descriptors.
- Sudo passwords: many hosts, such as TrueNAS or a hardened fleet, allow sudo only with a password, and a root login is worse. So the stream carries the password, under rules that keep it from carrying anything else: the bootstrap prints a ready line on stdout as root, and the binary is sent only after it. Before that, the [stderr relay](../src/remote/sudo.rs) answers sudo's marker prompt (sudo-rs wraps it in its own) by asking on `/dev/tty` in raw mode, so Ctrl-C cancels at once; after it, nothing is answered. A wrong password is asked again as sudo allows. Text left without a newline for 3s while answering is a question we can't answer, such as a one-time code, and ends the run. With no terminal, we refuse. The password lives only in a cleared buffer, and never in arguments, the environment, the run log or a file.
- Bootstrap: Python reads exactly N bytes into a memfd (`MFD_EXEC` when the sysctl exists) and execs it, else copies to a temp file; without Python, `sh` with `head -c`. Both print `scry-ready` first, and the binary waits for it, so junk from a login shell's startup files is reported as such. Nothing more is sent until the agent's hello. `agent --remove PATH` deletes the copy at start. Remote scripts go in single quotes, so they must hold no `'` or `\`. A dynamically linked local build is refused.
- Keep the process recognizable. Report the reason for a temporary file fallback. Honor `--temp-file` and never change the host's memfd policy.
- [Wire framing](../src/protocol/wire.rs) uses a little-endian `u32` length and postcard payload capped at 4 MiB. Exchange `Hello`, send one `Request`, and end the replies with `Done` or `Failed`. Escape agent text and clamp diagnostic spans to the local script.
- Stopping: the local side blocks stop signals before starting any thread, then forwards the first as `Control::Stop` and gives up on the second. It sends `Control::Ping` every 5s. The agent stops after 30s without hearing anything (`StopReason::Disconnected`), and `_exit`s 10s later if still stuck.
- [Several hosts](remote.md#several-hosts) (`remote/many.rs`): one agent and one thread per host, and one `Output` per host on the main thread, so formats, limits and warnings never mix. A host that fails doesn't stop the others, since in an incident some hosts are often down. Only one thing can use the terminal, so preflights run with `BatchMode=yes` and are repeated one at a time only for those that wanted to ask; sudo passwords are asked for before any agent starts. At most 8 preflights run at once, below sshd's default `MaxStartups` on a shared jump host. Every local ssh is started before the stop signals are blocked, since it would inherit the mask. One `StopWatcher` takes the signals, because each signal reaches only one waiting thread, and sets a flag that every agent's `LinkKeeper` passes on.
- Slow links: replies go through a bounded queue (1024) to a writer thread. Printf events are dropped when it is full and counted; other replies wait.
