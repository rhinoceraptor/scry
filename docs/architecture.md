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

Everything is in one crate. `syntax`, `types`, `ir` and `codegen` work without root and don't load anything, so they can be unit tested. `runtime` and `output` communicate only through `protocol`. In a local run its messages are passed by a function call, and in a remote run the same messages go over SSH.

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
| `types/` | Type checker: `mod` (blocks and statements), `script`, `value`, `map_value` and `attach` (the types of a checked script), `walk` (walks through one), `exprs`, `functions`, `strings`, `memory`, `vars`, `loops`, `maps`, `map_stmts` and `printing` (what each part of the language means), `names` (builtins and functions), `fields` (arguments of functions and USDT probes), `probes` (attach points, per-probe splitting), `pairs`, `places` (BTF struct access), `tracepoint` (format parsing), `target` (`Target` trait, `LocalTarget`; `FakeTarget` in tests), `host` (functions the traced host answers, such as `kaddr()` and `ksym()`), `pattern` (globs), `busy` (busy-probe warnings), `events` (software and hardware events), `evaluate` (constant and userspace evaluation), `tests` |
| `btf` | Our own BTF reader for `/sys/kernel/btf/vmlinux` |
| `symbols`, `usdt` | ELF function symbols for uprobes; `.note.stapsdt` parsing |
| `instructions` | Whether an address in a program starts an instruction, for uprobes inside functions |
| `kallsyms`, `addresses` | Kernel symbols by address and name; the address of a program's symbol in a process |
| `cgroups`, `names` | Cgroup IDs and paths; what error and signal numbers mean |
| `arch` | `pt_regs` offsets and register names for x86_64 and aarch64 |
| `ir` | Instructions with symbolic labels and a span each; `finish()` resolves jumps |
| `codegen/` | `insn` (encoding, helper allowlist, disassembler), `lower` (typed script to programs; its submodules are `plan` and `layout` for the maps and scratch space, then one for each part of the language), `validate` (independent check of the encoded bytecode before loading), `mod` (`Compiled`, map definitions) |
| `elf` | In-memory ELF object for aya |
| `format`, `timefmt` | `printf` format parsing (checker and output share it) and byte counts; our own strftime subset |
| `runtime.rs`, `runtime/` | The run loop and limits; `load` (loading programs and attaching them), `verifier` (the error for a refused program), `maps` (reading, clearing and decoding), `raw` (access to maps through `bpf(2)`), `stacks` (symbolization), `shown` (values shown as text), `command` (`-c`), `signals`, `memlock`, `syscall_entry` (per-CPU check), `trampoline` (module BTF), `refcount` (USDT), `tests` (including the root tests). Emits messages, never prints |
| `protocol/` | Versioned messages; `wire`: postcard frames for remote mode |
| `output` | Human text, JSON Lines or folded stacks (`folded`) from messages; escapes traced text; keeps several hosts apart (`hosts`) |
| `flamegraph` | The `flamegraph` command's script, and the SVG it draws from folded stacks |
| `session` | Runs one `Request` (run, check, probes, doctor) for both local runs and the agent |
| `remote/` | `ssh` (command line, ControlMaster), `preflight`, `binaries` (which build of scry to send), `bootstrap` (memfd or temp file), `agent` (both ends of the link), `many` (several hosts at once) |
| `fuzzing` | What the [fuzz targets](development.md#testing) check; only built for tests and `cargo fuzz` |
| `imports` | Finds and reads the files a script imports |
| `approval`, `runlog` | Plan hash for `--approved`; the local run log |
| `probes`, `doctor` | The `probes` and `doctor` commands |

## Parser and checker

- The parser is hand-written and uses no parser crates. It drives the lexer: it calls `next_token()` for ordinary tokens, and `probe_spec()` only where a probe can start, so the lexer needs no modes for probe names. The closing `/` of a predicate is the one followed by `{`. Nesting is limited to 64 levels.
- The parser expands probe groups and filters, so the checker and codegen never see them.
  - `probeset NAME = ...` is replaced by its probes wherever the name is used as a probe.
  - `filter NAME = expr` is replaced by its expression in predicates. The expression keeps the spans of the declaration. It ends where the next item starts, so the parser rewinds the lexer to read that token again as a probe.
  - Groups, filters, macros and pairs share one namespace, and must be declared above their first use.
  - A block that mixes kinds of probes is checked once for each kind.
- The client resolves imports (`imports`), so an agent never opens files named by a script.
  - `parser::next_import` parses until it reaches an import whose file isn't in the `Source`. The client reads that file, adds it and parses again.
  - No file is imported twice. Files are kept in the order in which the parser reaches them, so no table is needed to say which import means which file.
  - `Request.imports` carries the files. `Span::file` says which file a span is in, and JSON errors name that file as `source`. `ProbeBlock::order` and `Pair::order` keep the order of blocks across files.
  - Paths are checked both as given and with links followed. A world-writable directory is refused, unless it is sticky and the entry in it is a directory owned by the user or root.
- The parser also expands macros (`syntax/macros.rs`). It works on the syntax tree rather than on tokens, so an argument can't change how the macro is parsed.
  - The macro's statements go before the statement that uses it (`Parser::before`), and its value takes the place of the use. In places where an expression may not run, `before` is `None`, and only macros that just give a value are allowed.
  - The macro's own variables are renamed to `NAME#N`. `shown_var` removes the `#N` in messages.
  - Copies made by macros and filters count toward `MAX_EXPANSION`. It is measured in nodes of the syntax tree, including those of the arguments.
  - `Span::expansion` numbers each use, so that `macros::explain` can add "in macro `m`, used on line N" to errors, including those from the verifier. It isn't serialized, because the process that parsed the script adds these notes.
- A diagnostic is data: a stable kebab-case `Code`, a byte `Span`, a message and notes. `render()` is separate, so `--json` can use the same diagnostics. Error codes are part of the JSON interface, so don't rename them.
- Each value is signed or unsigned, and mixing the two gives a signed result. Tracepoint fields are signed if they are declared so. `pid`, `tid` and counts are unsigned. Literals are signed, except those above `i64::MAX`. The result of a shift has the signedness of its left side. Signed `/` and `%` are emulated, because `sdiv` needs Linux 6.6.

## Probe resolution

### Tracepoints

- The arguments of a tracepoint (`args`) come from its `format` file in tracefs.
  - System call tracepoints store raw 8-byte registers, so the width and signedness come from the C type.
  - `char[N]` fields can have stale bytes after the NUL, so codegen masks them.
  - The address of a `__data_loc` string is the context pointer plus the low 16 bits of the field. It is read with `bpf_probe_read_kernel_str`.
- Integer arrays are `FieldKind::Array`. They can be indexed (`ExprKind::Index`) or copied by `buf()`. Indexing a BTF array or pointer gives a `KernelPlace`.
  - A constant index is checked against the length of the array and becomes an offset.
  - For any other index, `places::element_address` calculates the address as the base plus the index times the element size. If the index isn't below the length of the array, the address is 0, so the read gives 0.
  - The verifier refuses an offset from the context if it can't tell that the offset is small enough. The check uses a separate copy of the index, so the verifier can't use it to limit the address. The index in the address is therefore also masked to the length rounded up to a power of two.
  - Elements of tracepoint arrays are then read with `Load` through `Context`, because a direct load from the context needs a constant offset.
- The checker expands wildcards (`*`, `?`) using `Target`. A field must have the same offset and kind in every match. `probe` and `func` become string constants, which splits a block into one program per probe.
- Raw tracepoints are `tp_btf` programs.
  - `btf_trace_NAME` is a typedef of a pointer to a function. It has the type ID that the kernel wants, and the types of the arguments. BTF has no parameter names for it, so the names come from `__traceiter_NAME` (Linux 5.10).
  - The first parameter is the tracepoint's own data, which isn't in the context. The slots of the context are read like those of a trampoline.
  - To find a tracepoint in a module, scry searches the raw bytes of each module's BTF for the name. `runtime/trampoline.rs` loads the program.
  - Wildcards in `scry probes` don't match raw tracepoints.
- Iterators (`types/iterators.rs`) are BPF iterators. `Run::run_iterators` reads each one to its end after `BEGIN`, and they are never pinned. Their arguments come from `struct bpf_iter__NAME`.
  - Output goes through the ring buffer, as for any other probe. The iterator's own output is only used for pacing. The program writes one byte to it per object with `bpf_seq_write`. scry reads 64 bytes at a time, or one if the script uses the ring buffer, then drains the ring buffer and checks signals and limits. Without this, one read would go through up to a million objects and overflow the ring buffer.
  - `bpf_seq_write` is on the allowlist because it only writes to the reader's own buffer.
  - The current task is scry itself. Builtins that describe it, and reads of user memory, are therefore refused, and scry's own processes aren't excluded. `-p` compares `args.task->tgid`, which can't work from another PID namespace, so it is refused there.

### Kernel functions and types

- `kprobe` and `kretprobe`: the names of the arguments come from BTF, and their values from `pt_regs` (`arch`). Arguments that are passed on the stack are refused. A wildcard matches the functions that are both in BTF and in `available_filter_functions`.
- `fentry` and `fexit`: the arguments are in the trampoline's `u64` slots, followed by `retval`. They are read with `Load`, because the verifier refuses arithmetic on a direct load from the context. aya loads a trampoline for each function, so each function gets its own program. A block with one program per probe is type-checked once for each attach point.
- `->` and `.` on values with BTF types become `Load { ptr, offset, size }`, or `ReadStr` for `char` arrays. There is one `bpf_probe_read_kernel` per pointer, so reading through NULL gives 0. Codegen needs no BTF. Casts to `(struct NAME *)` work on kernel pointers.
- A bitfield (`Location::Bits`) is read with the smallest load that covers it. An unsigned one is then shifted and masked. A signed one is shifted up, and then down arithmetically. Bits are numbered in little-endian order.
- Functions in kernel modules:
  - `available_filter_functions` says which module a function is in (`NAME [MODULE]`).
  - A module's split BTF continues the type IDs and strings of vmlinux. A split `Btf` therefore refers to its base rather than copying it. The base is `&'static`, because it is read once and leaked. Module BTF is kept in the same way.
  - A block uses the BTF of its module for every type. The type IDs of different modules overlap, so a block with functions from two modules is checked one probe at a time. If a pair keeps a pointer to one of the module's own types, it becomes a plain number.
  - If the module has no BTF, the function is attached by name without `args`, and `fentry` and `fexit` are refused. If it has BTF, `AttachPoint::Function.module` is set.
  - aya can't pass `attach_btf_obj_fd`, so `runtime/trampoline.rs` loads `fentry` and `fexit` programs for modules through raw `bpf(2)`:
    1. It finds the module's BTF object by name (`BTF_GET_NEXT_ID`, `GET_FD_BY_ID`, `OBJ_GET_INFO_BY_FD`).
    2. It puts the map descriptors from aya into the `ld_imm64` instructions.
    3. It links the callbacks after the program, and loads `elf::function_btf` with `BTF_LOAD` for the func_info.
    4. It attaches the program with `BPF_RAW_TRACEPOINT_OPEN`, and keeps the link's descriptor in `Loaded.uprobes`.
  - Attribute structs passed to `bpf(2)` must have no padding, because the kernel reads every byte of the given size. Uninitialized padding at offset 116 (`core_relo_cnt`) once made loads fail at random.
  - `kprobe:MODULE:FUNC` is checked against the module's BTF, or `Target::functions_in` if there is none. It is attached as `MODULE:FUNC`, and with the plain name if that fails with ENOENT. The plain name is needed because some kernels since 6.6 count symbols with the whole string as the name. Those kernels refuse an ambiguous plain name (EADDRNOTAVAIL) rather than pick one of the functions.
- Functions in BPF programs (`fentry:bpf:NAME`):
  - `runtime/programs.rs` lists the loaded programs (`PROG_GET_NEXT_ID`), and gets the names of their functions from func_info and the program's own BTF.
  - The attach point has the program ID and the type ID of the function, so `check`, the plan hash and the run agree on which program it is. If the program is loaded again, the approval no longer applies.
  - The probe is loaded like one on a module's function, with the descriptor of the traced program in `attach_btf_obj_fd`, which is a union with `attach_prog_fd`.
  - There is no `args` or `retval`. If the BTF of a function doesn't match what the verifier saw (`func_info_aux.unreliable`), the trampoline passes five registers instead of the arguments in the BTF, and userspace can't tell that this happened.
- Functions whose results depend on the host (`types/host.rs`):
  - `kaddr()` is a constant, read through `Target` from `/proc/kallsyms` while the script is checked. It is refused if several symbols have the name.
  - `ksym()` is an address until the host shows it as text. Its table has variables as well as functions, while the frames of stacks are named from functions only.
  - `cgroupid()` is the inode number of the cgroup v2 directory, from `stat`.
  - `cgroup_path()` asks the kernel for the path of an ID (`open_by_handle_at` with a kernfs handle). It doesn't search `/sys/fs/cgroup`, which can have tens of thousands of cgroups.
  - `uaddr()` (`addresses.rs`) is the address in the file for an `ET_EXEC` program. For other files, it adds the load address in the `-p` process, which comes from its executable mapping of the file. A `-c` command can't be used for this, because it hasn't started its program when the script is checked.
  - Each run finds these constants again, so an approved plan is still valid after a reboot moves them.

### User functions and CPU sampling

- `uprobe` and `uretprobe`: `symbols` reads `.symtab` and `.dynsym`, and converts addresses to file offsets. Arguments have no types. They are `args.arg0` to `args.arg5`, and `str()` reads them from user memory.
  - `find_binary` accepts a path, a program in `PATH`, or a library name. It looks for `libNAME.so*` in `/etc/ld.so.cache`, and then in the usual library directories. It reads glibc's 1.1 cache format, by itself or after the old one. It only considers entries with our architecture's flags, and uses the longest matching name.
  - `find_binaries` expands an absolute path with wildcards (`Target::user_binaries`), one directory level at a time. It only returns ELF files, with one name per inode. It stops at `MAX_BINARIES` = 256 files and 100,000 directory entries.
- Probes inside a function:
  - The offset in `kprobe:FUNC+OFFSET` is checked against the distance to the next symbol in `/proc/kallsyms`. The kernel decodes the function itself and refuses an offset that is inside an instruction (EILSEQ).
  - The kernel doesn't do this for uprobes on x86_64. It writes the breakpoint wherever it is told to, which corrupts the program if that is inside an instruction. For `uprobe:BIN:FUNC+OFFSET` and `uprobe:BIN:0xADDR`, `instructions` therefore decodes from the start of the function (with iced-x86's decoder, which is pure Rust) and refuses an address where no instruction starts.
  - The start of the function is the last symbol or `.eh_frame_hdr` entry before the address, so this also works for stripped files. If a file has neither, the probe is refused. A warning wouldn't be enough.
  - An address is the one in the file, as shown by `objdump`.
  - `args` is refused past the start of a function, but `reg()` works.
- USDT: the sites in `.note.stapsdt` are attached as uprobes. Their arguments are `Location::{Register, Memory, Indexed, Constant}`.
  - An operand can name a variable relative to `%rip`, as in `-4@72+mp_(%rip)`. It becomes a `Memory` location relative to the instruction pointer, which the kernel sets to the address of the probe before it calls uprobe handlers (`handle_swbp`). The displacement is the address of the symbol plus the offset, minus the address of the probe.
  - The symbols for this come from `.symtab` and `.dynsym`, or else from the debug file `/usr/lib/debug/.build-id/XX/REST.debug`, which is only read if it is needed. Ubuntu's libc doesn't have `mp_` in its own symbols. It is in `libc6-dbgsym` from the ddebs archive, which the VMs don't have, so the root test uses a note of its own.
  - `disp(%base,%index,scale)` becomes `base + index * scale` (`places::element_address`), and the value is loaded at `disp` from there.
  - A probe that is guarded by a semaphore has the file offset of the semaphore. `runtime/refcount.rs` opens the uprobe with `perf_event_open` and `ref_ctr_offset`, and attaches the program with `PERF_EVENT_IOC_SET_BPF`. aya only passes `ref_ctr_offset` when it uses multi-uprobes, which need Linux 6.6. `Loaded.uprobes` holds the descriptors. Dropping them detaches the probe and lowers the semaphore. The checker gives the warning `usdt-semaphore`.
- `profile` uses a CPU clock perf event on each online CPU, at 1000 Hz at most.
- `software` and `hardware` (`types/events.rs`) work in the same way, with the number of the event and a period. Wildcards in `scry probes` don't match them, because `s*:*` there means the categories of tracepoints. Whether the machine has an event is only known when the probe is attached (ENOENT, or EOPNOTSUPP on arm64), so `check` can't report a missing one.

## Pairs

See [pair syntax](language.md#pairs). The checker lowers each pair to a start
block and an end block. All handlers share the same end program because the
kernel doesn't order programs on one probe. A successful delete gates the
handlers so two ends can't claim the same start.

- If a key starts again before it ends, the new start replaces the old one and is counted (`restarted`). This gives wrong durations for recursive functions. `pair nested` avoids that with a stack for each key, which holds `MAX_NESTING` = 8 starts. Further starts are counted as `too_deep`.
- An end without a start is counted as `unmatched`. At the start of a run, these are calls that were already in progress.
- If the map is full, new starts are refused and counted as `dropped`. Starts never expire by age, because the oldest ones may be the hung operations that the user is looking for.
- Other probes can read an open start with `NAME[KEY].field`, `NAME[KEY].ns` and `has_key(NAME[KEY])` (`TypedExprKind::OpenStart`). It is copied to a lookup area, like a map read. For a nested pair, this is the latest start on the stack, whose position is checked as in `nested_pop`. `ExprKind::Index` holds a list of indexes for this.
- Only the start of a pair can have a predicate. One on the end is refused, because the starts of the ends that it skips would stay open.
- Wildcards on both sides give the warning `ambiguous-pair`, unless the key uses `func` or `probe`.
- `(dev, sector)` isn't always unique for block I/O (flushes, partial completions); the docs say so.

## Runtime

- `BEGIN`, `END` and `interval` run in userspace, but this isn't part of the language. `printf`, `print`, `clear` and `exit` mean the same everywhere. Userspace blocks perform them directly, and kernel probes send them as ring buffer records. The compiler decides where an `interval` block runs, so a version that uses perf events could be added later without changing what scripts mean.
- A run stops (`StopReason`) at its time limit, if there is nothing to trace, on a signal, on `exit()`, at the event limit, if the connection is lost, or when the `-c` command exits.
- `-p PID` adds a check to the top of every probe, which exits if `tgid` isn't the PID. There are no warnings about busy probes in this case.
- PID namespaces: if `/proc/self/ns/pid` isn't the root namespace (inode `0xEFFFFFFC`), as in a container, the PIDs for `-p`, `-c` and self-exclusion belong to that namespace. The start of each program then gets the tgid with `bpf_get_ns_current_pid_tgid(dev, ino)` (Linux 5.7). This fails for a task whose active namespace is a different one, even a child of ours. Such a task is never excluded, and never matches `-p`. `pid` and the other builtins are still IDs in the root namespace.
- `-c CMD` only works locally. `--host` refuses it, and agents refuse a request that has one, because it would run as root on the traced host.
  - The command is forked, and waits on a pipe until the probes are attached and `BEGIN` has run. It is then traced as with `-p`.
  - A plain command without shell syntax is executed directly. One with shell syntax runs under `sh -c`. dash forks even for a single command, so only the shell itself is traced.
  - If the command is still running when the run stops, it gets SIGTERM, and SIGKILL 1s later.
- Self-exclusion: `session::own_processes()` goes from this process up through its ancestors to the last one named `sshd*`. It never goes past a process whose parent is init. The top of every probe compares the tgid with each of these processes, of which there are at most `MAX_EXCLUDED` = 16. `Started.excluded` names them.
- Busy probes: `types::busy` warns about blocks without a predicate on tracepoints and functions that are known to fire often.
- Detaching many probes is slow. Each tracepoint takes about 50ms, and the kernel detaches them one at a time, so using threads didn't help.
  - With 20 probes or more (`STOP_FLAG_PROBES`), every program first checks `stopped`, an array with one entry, and does nothing once it is set. This costs an array lookup for each event.
  - When such a run stops, the runtime sets the flag, waits 20ms for programs that are already running, drains the ring buffer, runs `END` and sends the results. It then sends `Message::Detaching` and detaches.
  - With fewer probes, it detaches first, which is quick.

## Safety and output

- `check` compiles the script on the target, including over SSH. It reports the plan and loads no BPF programs. A remote check still sends the binary. The output must say both of these things clearly.
- `--approved` detects changes to a plan that was checked. It doesn't prove that a person approved it, because anyone can copy the hash. That approval belongs in the caller's permission prompt. The docs should tell teams to approve production tracing in advance.
- The plan hash (`approval`) is a SHA-256 over fields that are each preceded by their length. It is shown as 16 hex digits.
  - The fields are a version tag (currently `scry plan v4`), the script, imported files, arguments, every limit, `-p`, `-c`, `include_self`, the expanded probes, and the target's hostname, kernel release and machine.
  - It is computed on the target. `--approved` computes it again, and refuses with `plan-changed` before loading anything if it differs. The error doesn't include the new hash.
- The run log (`runlog`) is JSON Lines in `$XDG_STATE_HOME/scry/runs.jsonl`, or `~/.local/state/...` if that isn't set.
  - The directory has mode `0700` and the file `0600`. The file is opened with `O_NOFOLLOW`, and refused if someone else owns it.
  - Only `run` is logged, with a `start` line and an `end` line that have the same `id`.
  - If the log can't be written, the run continues and prints a notice.
- Keep trace output out of the log. Treat it as untrusted data, escape control characters, and keep traced values in separate JSON fields. Never use it to authorize a later run.
- Folded output only keeps the names of functions, so that stacks that differ in offsets are added up. To do this, it parses the text of the frames as written by the runtime. This is `name+0x1f`, `name+0x1f [module]`, `name+0x1f (/path)` or `0x7f12 (/path)`. With `kstack(perf)` each has 16 hex digits before it, and with `kstack(raw)` there are only those digits. If you change the text of frames in `runtime/stacks.rs`, make the same change in `output/folded.rs`.
- Flame graph SVGs put traced names only in escaped text and attributes. Their zoom script sets names only through `textContent`.
- Count and report failed updates, lost and dropped events, truncated loops and unmatched pairs with the affected results.
- Keep diagnostic codes stable and the JSON versioned. The version of the remote protocol is that of the package, from `Cargo.toml`. Both sides must have the same version, and it isn't bumped for protocol changes until scry has users. Strings are sent as raw bytes, and `output` escapes them.

## Remote transport

See [remote mode](remote.md) for the delivery sequence, cleanup guarantees,
approval and host requirements.

- Use the system `ssh` so the user's config, keys, jump hosts and proxy commands work. Never request a PTY on the binary stream.
- `--ssh-command` is shell code that runs as `sh -c 'CMD "$@"'`. Our own options (`-T`, `ConnectTimeout`, ControlMaster with `ControlPersist=10m`, `ServerAliveInterval=15`) are only added if its first word is `ssh`, and our ControlMaster only if `ssh -G` shows none. Sockets are in `$XDG_RUNTIME_DIR/scry` or `/tmp/scry-UID`, which must be owned by us with mode `0700`. Hosts that start with `-` are refused.
- Preflight: a single `sh` script prints `key=value` lines about the host: its architecture and kernel, the user ID, BTF, whether sudo works with or without a password, Python, `memfd_noexec`, and a temp directory that can be used. It runs in the foreground so that ssh can ask questions, and opens the master connection that the agent uses later.
- Check the architecture before sending the binary. A host of another architecture needs `--remote-scry-binary`. scry doesn't search for a build or carry one, because this is rarely needed and an explicit path leaves nothing to guess. The file's ELF header says which hosts it is for. The bootstrap runs under `sudo -n` unless we are already root, or `sudo -S -p MARKER` if sudo wants a password. The whole bootstrap runs under sudo, because sudo closes inherited file descriptors.
- Sudo passwords: many hosts, such as TrueNAS or a hardened fleet, only allow sudo with a password, and logging in as root would be worse. The password is therefore sent over the stream, with rules that make sure that nothing else is sent in its place:
  - The bootstrap prints a ready line on stdout once it is root, and the binary is only sent after that line.
  - Before the ready line, the [stderr relay](../src/remote/sudo.rs) answers the prompt from sudo that has our marker (sudo-rs puts it inside its own prompt). It asks for the password on `/dev/tty` in raw mode, so Ctrl-C cancels at once. After the ready line, it answers nothing.
  - If the password is wrong, it asks again as often as sudo allows.
  - Text that stays without a newline for 3s during this time is a question that we can't answer, such as one for a one-time code, and ends the run.
  - If there is no terminal, the run is refused.
  - The password is only kept in a buffer that is cleared. It is never in arguments, the environment, the run log or a file.
- Bootstrap: Python reads exactly N bytes into a memfd (with `MFD_EXEC` if the sysctl exists) and executes it, or else copies it to a temp file. Without Python, `sh` does the latter with `head -c`.
  - Both print `scry-ready` first, and the binary is sent after that. If the startup files of a login shell print something else, this can then be reported as the cause.
  - Nothing more is sent until the agent's hello arrives.
  - `agent --remove PATH` deletes the copy when it starts.
  - Remote scripts are put in single quotes, so they can't contain `'` or `\`.
  - A local build that is dynamically linked is refused.
- Keep the process recognizable. If a temporary file is used instead of a memfd, report the reason. Honor `--temp-file`, and never change the host's memfd policy.
- [Wire framing](../src/protocol/wire.rs) uses a little-endian `u32` length and postcard payload capped at 4 MiB. Exchange `Hello`, send one `Request`, and end the replies with `Done` or `Failed`. Escape agent text and clamp diagnostic spans to the local script.
- Stopping: the local side blocks stop signals before it starts any thread. It forwards the first signal as `Control::Stop`, and gives up on the second. It sends `Control::Ping` every 5s. The agent stops if it receives nothing for 30s (`StopReason::Disconnected`), and calls `_exit` 10s later if it is still stuck.
- [Several hosts](remote.md#several-hosts) (`remote/many.rs`): each host has its own agent, its own thread, and its own `Output` on the main thread, so formats, limits and warnings are never mixed. If one host fails, the others continue, because some hosts are often down during an incident.
  - Only one thing can use the terminal at a time. Preflights therefore run with `BatchMode=yes`, and are repeated one at a time for the hosts that wanted to ask something. Sudo passwords are asked for before any agent starts.
  - At most 8 preflights run at once. This is below sshd's default `MaxStartups`, which matters for a shared jump host.
  - Every local ssh is started before the stop signals are blocked, because it would inherit the signal mask.
  - A signal only reaches one of the threads waiting for it, so a single `StopWatcher` receives them all. It sets a flag that the `LinkKeeper` of every agent passes on.
- Slow links: replies go through a queue of at most 1024 to a writer thread. If it is full, printf events are dropped and counted, while other replies wait.
