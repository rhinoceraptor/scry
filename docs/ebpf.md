# eBPF implementation notes

Read [the architecture decisions](architecture.md#decisions-and-why) before
changing the compiler or loader. The [development guide](development.md#testing)
covers real verifier tests and how to handle a rejection.

## Verifier rules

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

## Program layout

See [lower.rs](../src/codegen/lower.rs) for offsets, record kinds and limits.

- One program per block (`p0`, `p1`, ...), with its `bpf_loop` callbacks (`pN_loopM`) in `.text`, sharing maps `m0..`, `errors`, `scratch`, `start` (run start time for `elapsed`), `stacks`, `pairN` and the ring buffer.
- `r6` holds ctx, `r7` points to scratch, and `r8`/`r9` are used by nested pairs. The update slot is 16 bytes at `r10-24`; expression temps start at `r10-32` (`expression-too-complex` past that). A `bpf_loop` callback's temps start at `r10-32` again, so a probe with callbacks is also refused with `expression-too-complex` when its stack and its deepest callback's, each rounded up to 32 bytes, come to more than 512 (see [Kernel differences](#kernel-differences)).
- Scratch holds the key/record area, the lookup area, pair state, then variables (at most `MAX_VAR_BYTES` = 4 KiB per block).
- `errors` holds one failed-update counter per map, then lost ring buffer events, then pair counters (`PAIR_COUNTERS` per pair), then loops stopped at their most passes.
- After verifying a program, the kernel grows some instructions: it inlines map lookups and some helpers, all of `bpf_loop` on newer kernels, guards division by a register, and turns some `perf_event` context loads into two. A jump that no longer fits 16 bits makes it refuse the program ("cannot be patched due to 16-bit range"). `ir::Builder::finish` counts each instruction a jump spans at `Insn::most_patched_slots`, a generous bound (16 for a call, 32 for `bpf_loop`, 8 for division by a register, 2 for a load), and refuses with `program-too-large` past 32767. The root test `the_longest_jumps_codegen_allows_still_load` loads the longest jumps that allows.
- Jumps only go forward, except a loop's jump back to its top. The kernel rejects unreachable code, so the checker leaves out statements after an unconditional `exit()` or `break` (with an `unreachable-code` warning, after checking them), and a loop whose body always leaves gets no jump back.
- Ring buffer records are a `u32` kind, a `u32` format index (or map or pair index for `RECORD_PRINT`, `RECORD_CLEAR`, `RECORD_PRINT_OPEN`: userspace does those as a userspace block would, checking the index), then arguments laid out like keys, sent with `BPF_RB_NO_WAKEUP` to a 256 KiB ring polled every 100ms. Each read stops after 100ms, or at the time limit, even if the ring isn't empty: probes that fire fast enough refill it as fast as it is read, and the run must still get back to its time limit and signals. After the probes detach, the ring is read to the end, so every record is printed or, if the ring was full, counted as lost.
- Ring buffer sizes must be a power-of-two multiple of the target page size. Allow for 16 KiB pages on arm64.
- `BpfHelperFunction` is the observe-only allowlist, and `validate::ALLOWED_HELPERS` is a second copy that a test keeps in step. Add a helper to both only in the same change as the code that emits it. Don't add helpers the kernel refuses in tracing programs (spin locks), or helpers newer than 5.8 without a fallback.

## Bytecode validation

`codegen/validate.rs` checks every object before `runtime::load` loads it, and after every compile in debug builds, so all tests run it. It decodes the encoded bytes with its own opcode table, and refuses: instructions outside the forms codegen emits or with unused fields set, helpers off its allowlist, writes to r10, r10 accesses outside the stack or unaligned, jumps that don't land on an instruction in the same function, code that runs off the end or can't be reached, and missing maps or callbacks. Every jump must also fit 16 bits with what it spans counted at its most patched size, by its own copy of those counts. Across a program and its callbacks it holds the total to 1,000,000 instructions and applies the combined stack limit, with each function's depth taken as the deepest r10 offset it names, including helper pointers built as `rX = r10; rX += off`. A refusal is a codegen bug, reported with the function, slot and instruction. The verifier remains the judge of everything else: registers read before they're set, null checks, pointers derived from r10, and loop bounds, since counted loops jump backward. The check sees bytes before aya or `runtime/trampoline.rs` fill in map fds and callback offsets, which only change an `ld_imm64`'s `src` and immediate.

## Loop budgets

- Loops share one budget of passes: in probes on kernels without `bpf_loop`, loops, nested ones multiplied, run a body at most `MAX_LOOP_PASSES` = 100 times. The verifier follows each pass of a real loop, and keeps every branch it hasn't taken yet on a stack it caps at 8192 entries (`The sequence of 8193 jumps is too complex`), so a cap of 1000 passes left room for only about 8 branches per pass. Unrolled passes count against the same stack, hence one budget for both.
  - With constant bounds, `for $i in A..B` is unrolled in the checker: the body is checked once per value with `$i` a constant and flattened into the statement list, or more than 100 passes are refused.
  - Otherwise it is `TypedStmt::Loop` with a `Counter`: `$i` and the end are hidden scratch variables, the bounds are evaluated once, and the loop stops after `max_passes`, which is 100 divided by the unrolled passes around and inside it (`Checker::deepest`). A loop stopped there is counted in `errors` (kernel) or `Session::cut_loops` (userspace) and reported as `Finished.cut_loops`. A loop like that can't contain another one. Codegen keeps the pass count in a stack slot, where the verifier knows its value, since scratch values are unknown to it; the slot is dead after the loop, so states after it still prune.
  - Long loops (`MAX_LONG_LOOP_PASSES` = 10,000 passes, not divided by unrolled loops): in userspace blocks, and in probes when `Target::has_bpf_loop()` (kernel release 5.17 or later, by `uname`; a backport goes unnoticed, which only means shorter loops). There a `Counter` loop has `callback` set, and so does a constant loop of more than 100 passes, which isn't unrolled. Codegen lowers the body into a `Callback` (its own `Builder`, temps from `r10-32` again) and calls `bpf_loop(n, callback, &slots, 0)`, `n` clamped to the cap. The slots on the program's stack hold ctx, then a stop flag: the callback reloads ctx into `r6` and scratch into `r7`, and on `break` or `exit()` sets the flag to 1 or 2 and returns 1, so the program jumps to its own exit for 2. The counter is incremented in the callback. An inner loop must still be unrolled, within 100 passes. Older kernels keep the verifier-followed loop.
  - `break` jumps to the end of the innermost loop. An unrolled loop whose passes contain a `break` stays a `TypedStmt::Loop` with no counter, for the jump to have an end. A variable set in a loop with a `break`, or with bounds that aren't constants, isn't set after it.

## Maps and values

- Keyed aggregates use a preallocated `PERCPU_HASH`, keyless ones a one-entry `PERCPU_ARRAY`, unless something deletes from them (`MapInfo.deleted`): then a one-entry hash under 8 zero bytes, since only a hash delete reaches every CPU. Deleting a histogram entry deletes each bucket key, unrolled. Keys are built in scratch, zeroed first. A failed insert increments `errors[map]`, shown next to the map.
- A map's value kind is fixed by its first use. Key types unify across uses: integer parts become signed if any use is, and string parts take the longest use's length.
- `min`/`max` keep a value and a set flag per CPU; `avg` and `stats` keep sum and count. `hist`, `lhist` and `llhist` add a `u64` bucket to the key. `llhist`'s bucket bounds come from `protocol::LogLinear::bounds`, shared by codegen (a forward-only binary tree of comparisons) and output.
- Plain values (`@m[k] = expr`) are `MapValue::Value` in a shared `HASH`. Reads are `MapRead` (0 if missing), built in their own scratch area (`lookup_base`), one area per level for reads in a read's key (`MAX_READ_DEPTH` = 4). `@n[k] = @n[k] + 1` isn't atomic across CPUs (documented).
- Strings as values (`MapValue::Str { len }`, the longest assigned) are shared like plain values, with the string after the key in scratch for the update. A keyless one is a hash under 8 zero bytes. A read copies whole words from the map's value into the string's space, which the caller zeroed.
- In userspace blocks, `Session::read_maps` replaces each `MapRead` and `HasKey`, innermost first, just before its statement runs: the key is laid out by `maps::encode_key` (integers and strings only) and looked up, and aggregates merge across CPUs as `print()` does. Probes can't read aggregates, since they see only their CPU's part (`bpf_map_lookup_percpu_elem` needs 5.19).
- `self->x` is the map `self->x[tid]`, made by the parser.
- `has_key` runs in probes; `len` and `print(@m, N)` in userspace. `clear`, `zero` and `trunc` are one `TypedStmt::Clear` with a `Keep`; `zero` replaces values with `BPF_EXIST`, so nothing a probe deleted comes back. `normalize` divides in `Session::snapshot`, and the snapshot says so (`divided_by`). `printa` registers a format whose arguments are the key's types with the value's inserted at `value_at` (`%@`, else last), and sends each entry as a printf message.
- Hash keys are read through `[u8; N]` dispatch, so keys are capped at `MAX_KEY_SIZE` = 128.
- A `delete` may come above the map's first assignment. The checker goes in order, so the first pass passes over such a delete (`Checker::deferred`), and if there was one, a second pass checks the script again with the first pass's maps (`Checker::later`), which only `delete` looks at.

### Tuples

Tuples are `Type::Tuple(&'static [Type])`, interned by `Type::tuple` (leaked, one per distinct element list) so `Type` stays `Copy`. Elements are integers and strings, at most `MAX_TUPLE_LEN` = 8, laid out like key parts (`Type::size`). A variable or map assigned tuples in several places takes the widest of them (`Type::widen`), and codegen lays it out by that type (`TypedBlock.var_types`, `MapValue::Tuple`), not by the expression's, so tuples are copied element by element between layouts (`copy_tuple`). A tuple written out for a variable is built at the start of scratch and then copied, since its elements can read the variable. `t.N` of a tuple written out is that element (folded by the checker); otherwise it is `TypedExprKind::Element` of a variable or map read. Maps of tuples are shared hashes with the value built after the key and read through raw `bpf(2)`, like strings (`CompiledMap::is_raw`). In userspace, `Session::read_maps` writes a read tuple out as a `TypedExprKind::Tuple`. Tuples can't be compared, be keys, be kept by pairs or hold tuples; `printf` shows them with `%s`, JSON as arrays.

## Strings and formatted values

- Every string in scratch is zero from its first NUL to the end of its space. String comparison (`compare_strings`, also `strncmp`) relies on this; keep it true for any new string source.
- A string variable's slot fits its longest string, and every assignment zeroes the whole slot. Where paths meet (`if`, loops), the checker gives the variable the longest type any of them left (`Checker::widen_vars`). A string worked out from the variable it is assigned to is built at the start of scratch and then copied.
- `strlen()` and `str_concat()` (`codegen/lower/strings.rs`) are unrolled over words, with no loops, so they work the same on every kernel. `strlen()` counts the bytes that aren't zero with arithmetic alone: a length the verifier knew would make it follow the rest of the program once for each. `memcmp()` is a `StrNcmp` of `Type::Bytes`.
- `Type::Formatted(User | Ipv4 | Time | Syscall)` is an integer in the kernel, shown as text by `runtime/shown.rs` on the traced host. Allowed as map keys and `printf %s` only, and `strftime()` not as a key.
- `usym()` keeps an address and tgid together for symbolization on the traced host. `syscall()` uses the native number table in `arch.rs`. Both send text using the existing string value.
- `join()` is 16 fixed 64-byte slots joined in userspace; `printf` only.
- `Type::Bytes { len, address }` is bytes copied whole, with nothing masked after a NUL (`TypedExprKind::ReadBytes`, from the tracepoint context or through a pointer). `buf()` makes raw ones (`Value::Bytes`, `%r`, `{"hex": ...}` in JSON); `ntop()` of a 4- or 16-byte array or struct makes addresses, shown as text on the traced host. Map keys and `printf` only.
- `buf(ptr, length, max)` reserves a length word and a zeroed, aligned slot for `max` bytes. The helper reads the clamped length only. The decoder bounds the length again before slicing.
- `user_field()` resolves a scalar offset and width from BTF and emits a user load, with the field's signedness.

## Stacks

Stacks don't use the kernel's `STACK_TRACE` map, which refuses a stack whose bucket holds a different one (`EEXIST`), so it loses stacks long before it is full.

`bpf_get_stack` into scratch, a 64-bit hash over all 127 words unrolled in the program, top bit set, and the frames saved in a `HASH` map `stacks` under the hash. `kstack(N)` passes `bpf_get_stack` the size of N frames and hashes only those; the rest of the saved value is whatever was in scratch, so the map key's type carries N and userspace reads no further. A key word without the top bit is the errno. A missing hash means the map was full. A `ustack` key, like a `usym()` one, is hash (or address) then a word with the tgid in its low half and an image identity in its high half: `(start_boottime / (NSEC_PER_SEC / USER_HZ)) ^ start_code ^ (start_code >> 32)`, truncated to 32 bits, read through `bpf_probe_read_kernel` from `current->group_leader` and `current->mm` at offsets the checker takes from BTF (`TypedScript.image`; 0 when a field is missing). `/proc/PID/stat` gives the same two values as fields 22 and 26, so userspace can tell whether a PID still runs the program a stack came from. Pair captures store these same words at issue time and copy them into keys on completion. With `--build-ids` (`compile_in(.., build_ids)`, `Request.build_ids`), user stacks call `bpf_get_stack` with `BPF_F_USER_STACK | BPF_F_USER_BUILD_ID`, so each frame is a 32-byte `struct bpf_stack_build_id` (status, 20-byte build ID, file offset or, with status 2, the address); the stack map's values and the scratch area grow to 32 × 127 bytes, kernel stacks use the start of them, and the hash covers all 508 words. `Compiled.build_ids` tells the runtime how to read them (through `raw::get`, since the value size varies). It is opt-in because of the memory and the per-frame lookup in the kernel. `runtime/stacks.rs` finds a build ID among the symbol tables already read (each records its own), then the process's files, then `/usr/lib/debug/.build-id`, then a scan of up to 20,000 files in `PATH` and the library directories that reads only their notes (`symbols::read_build_id`). `runtime/stacks.rs` names frames from `/proc/kallsyms`, and for user stacks from `/proc/PID/maps` and the file's symbols, scanning new processes once a second. Maps are kept per (pid, identity) and read twice around the identity, so an exec in between isn't mixed in. Symbol tables are kept per (device, inode) and read through `/proc/PID/map_files/` while the process runs; afterwards a path is used only if it leads to the same device and inode. Rust and C++ names are demangled.

## ELF and loading

These details apply to the Aya and object versions in [Cargo.toml](../Cargo.toml).
Check them again when updating those dependencies.

- aya-obj finds programs in executable sections named like `tracepoint/...`, one per `SymbolKind::Text` symbol with a non-zero size. Legacy maps go in a `maps` section, one `SymbolKind::Data` symbol per map, holding a `bpf_map_def` of at least 20 bytes. The license goes in a `license` section. Programs without callbacks need no `.BTF` section.
- Map relocations: aya only checks the target symbol. Use `R_BPF_64_64` on the `ld_imm64`. object writes BPF relocations as REL with the addend in the section data, so the addend must always be 0.
- aya raises `RLIMIT_MEMLOCK` to unlimited on EPERM before 5.11. We raise it first by what the run needs (`runtime/memlock.rs`), so it stays bounded unless that isn't enough.
- aya's typed maps need key sizes known at compile time, so the runtime dispatches on key size. Pair maps and maps of strings, with varying value sizes, use raw `bpf(2)` (`runtime/raw.rs`).
- aya-obj's BTF internals are crate-private, hence our own `btf`.
- Callbacks: an `ld_imm64` with an `R_BPF_64_64` relocation to a `Text` symbol in `.text` makes aya-obj link that function after the program's instructions and set `BPF_PSEUDO_FUNC` with the relative offset (`Insn::LoadFunc`). The kernel requires BTF func_info for a program passing a callback ("missing btf func_info"), and a static FUNC for the callback, so with callbacks `elf.rs` writes a minimal `.BTF` (`long`, `void *`, one FUNC for programs and one for callbacks) and a `.BTF.ext` with func_info for every program section and `.text`; aya-obj refuses to link a function whose func_info presence differs from the program's (`FunctionInfoMismatch`). Without callbacks no BTF is written.

## Kernel differences

- Some stable kernels (Ubuntu's 7.0 from 7.0.0-38, 7.1.6 on) carry a bad backport of "tracing: perf: Fix stale head for perf syscall tracing": BPF programs on `syscalls:sys_enter_*` events that read user memory (those with a `__data_loc ... __NAME_val` field, such as openat, write, execve, but not read or close) run on CPU 0 only. `runtime/syscall_entry.rs` tests for it, attaching a probe on `sys_enter_openat` filtered to its own thread and calling `openat` on each allowed CPU; `run` does this before attaching a script with such a tracepoint and sends `Message::Warning` (`syscall-entry-cpus`), which output repeats after the results, and `doctor` reports it. The test VMs pin 7.0.0-34.
- Per-CPU hash elements are reused after `delete`. Kernels before "bpf: Zero-fill re-used per-cpu map element" (5.10, backported to some stable kernels) leave other CPUs' old values, so counts after a delete can be too high. `doctor` warns on 5.8 and 5.9.
- Linux 6.8 adds a `bpf_loop` callback's stack to its program's, each rounded up to 32 bytes, and refuses a total over 512 ("combined stack size of 2 calls is 544. Too large"). Ubuntu's 7.0.0-34 accepts the same program. Codegen and `codegen::validate` both apply the 6.8 rule.
- Tracepoint links are tied to file descriptors, so they detach when the process exits.
- fentry needs 5.5 on x86_64 and 6.0 on arm64. ENOTSUPP (524) at load becomes a clear error.
- User strings read at syscall entry can come back empty if the page isn't faulted in yet.
- Debian's and Ubuntu's dash forks even a lone command given to `sh -c`.
