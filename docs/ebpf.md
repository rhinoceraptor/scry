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

- Each block is one program (`p0`, `p1`, ...). Its `bpf_loop` and `bpf_for_each_map_elem` callbacks (`pN_loopM`) are in `.text`. The programs share the maps `m0..`, `errors`, `scratch`, `start` (when the run started, for `elapsed`), `stacks`, `pairN` and the ring buffer.
- `r6` holds the context, `r7` points to scratch, and `r8` and `r9` are used by nested pairs.
- On the stack, the update slot is 16 bytes at `r10-24`, and the temporaries of expressions start at `r10-32`. An expression that needs more than fits is refused with `expression-too-complex`.
- The temporaries of a `bpf_loop` callback also start at `r10-32`, in its own stack. A probe with callbacks is refused with the same error if its stack and that of its deepest callback, each rounded up to 32 bytes, come to more than 512 bytes (see [Kernel differences](#kernel-differences)).
- Scratch holds, in this order, the area for keys and records, the lookup area, the state of pairs, and variables (at most `MAX_VAR_BYTES` = 4 KiB per block).
- `errors` holds, in this order, a counter of failed updates for each map, the lost ring buffer events, the counters of pairs (`PAIR_COUNTERS` for each pair), and the loops that were stopped at their limit of passes.
- After it verifies a program, the kernel replaces some instructions with longer sequences. It inlines map lookups and some helpers, including all of `bpf_loop` on newer kernels. It adds a check to division by a register, and turns some loads from a `perf_event` context into two.
  - If a jump then no longer fits in 16 bits, the kernel refuses the program ("cannot be patched due to 16-bit range").
  - `ir::Builder::finish` therefore counts each instruction that a jump spans as `Insn::most_patched_slots`, which is a generous limit: 16 for a call, 32 for `bpf_loop`, 8 for division by a register, and 2 for a load. It refuses jumps over more than 32767 with `program-too-large`.
  - The root test `the_longest_jumps_codegen_allows_still_load` loads the longest jumps that this allows.
- Jumps only go forward, except for the jump of a loop back to its top.
- The kernel rejects code that can't be reached. The checker therefore leaves out statements after an unconditional `exit()` or `break`, after checking them, and gives the warning `unreachable-code`. A loop whose body always leaves it gets no jump back.
- A ring buffer record is a `u32` kind, a `u32` index, and then arguments that are laid out like keys. The index is that of a format, or of a map or pair for `RECORD_PRINT`, `RECORD_CLEAR` and `RECORD_PRINT_OPEN`. Userspace checks this index, and then does the same as it would for a userspace block.
- Records are sent with `BPF_RB_NO_WAKEUP` to a 256 KiB ring, which is polled every 100ms.
  - Each read stops after 100ms or at the time limit, even if the ring isn't empty. Probes that fire fast enough can refill the ring as fast as it is read, and the run must still get back to checking its time limit and signals.
  - After the probes are detached, the ring is read to the end. Every record is then either printed or, if the ring was full, counted as lost.
- Ring buffer sizes must be a power-of-two multiple of the target page size. Allow for 16 KiB pages on arm64.
- `BpfHelperFunction` is the allowlist of helpers that only observe. `validate::ALLOWED_HELPERS` is a second copy, and a test checks that they are the same. Only add a helper to both in the same change as the code that emits it. Don't add helpers that the kernel refuses in tracing programs (spin locks), or helpers newer than 5.8 without a fallback.

## Bytecode validation

`codegen/validate.rs` checks every object before `runtime::load` loads it. Debug builds also run it after every compile, so all tests run it. It decodes the encoded bytes with its own opcode table, and refuses:

- instructions in a form that codegen doesn't emit, or with unused fields set
- helpers that aren't on its allowlist
- writes to `r10`, and accesses through `r10` that are unaligned or outside the stack
- jumps that don't land on an instruction in the same function
- code that can't be reached, or that runs off the end
- missing maps or callbacks
- jumps that wouldn't fit in 16 bits after the kernel's patches, according to its own copy of the largest patched sizes
- a program that has more than 1,000,000 instructions including its callbacks
- a program that is over the combined stack limit with its callbacks. The depth of each function is the deepest `r10` offset that it uses, including pointers for helpers that are built as `rX = r10; rX += off`.

If it refuses an object, that is a bug in codegen. The error names the function, slot and instruction.

The verifier checks everything else: registers that are read before they are set, null checks, pointers derived from `r10`, and the bounds of loops, because counted loops jump backward.

The validator sees the bytes before aya or `runtime/trampoline.rs` fill in map descriptors and callback offsets. Those only change the `src` and immediate of an `ld_imm64`.

## Loop budgets

- In probes on kernels without `bpf_loop`, all loops share one budget: a body runs at most `MAX_LOOP_PASSES` = 100 times, where the passes of nested loops are multiplied.
  - The verifier follows each pass of a real loop. It keeps every branch that it hasn't followed yet on a stack with at most 8192 entries (`The sequence of 8193 jumps is too complex`). With a limit of 1000 passes, there was only room for about 8 branches per pass.
  - The passes of unrolled loops use the same stack, which is why there is one budget for both.
- With constant bounds, the checker unrolls `for $i in A..B`. It checks the body once for each value, with `$i` as a constant, and adds the results to the list of statements. More than 100 passes are refused.
- With other bounds, the loop becomes a `TypedStmt::Loop` with a `Counter`.
  - `$i` and the end are hidden scratch variables, and the bounds are evaluated once.
  - The loop stops after `max_passes`, which is 100 divided by the unrolled passes around and inside it (`Checker::deepest`). Loops that are stopped there are counted in `errors` (kernel) or `Session::cut_loops` (userspace), and reported as `Finished.cut_loops`.
  - Such a loop can't contain another one.
  - Codegen keeps the number of passes in a stack slot, because the verifier knows the values of those but not of scratch. The slot isn't used after the loop, so the verifier can still prune the states that follow.
- Long loops can have `MAX_LONG_LOOP_PASSES` = 10,000 passes, which isn't divided by unrolled loops. They are allowed in userspace blocks, and in probes if `Target::has_bpf_loop()` is true. That checks for kernel release 5.17 or later with `uname`. It misses backports, which only means shorter loops.
  - In such a probe, a `Counter` loop has `callback` set. So does a loop with constant bounds and more than 100 passes, which isn't unrolled.
  - Codegen lowers the body into a `Callback`, which has its own `Builder`, and temporaries from `r10-32` again. It calls `bpf_loop(n, callback, &slots, 0)`, with `n` limited to the maximum.
  - The slots are on the program's stack, and hold the context and a stop flag. The callback loads the context into `r6` and scratch into `r7`. It also increments the counter.
  - On `break` or `exit()`, the callback sets the flag to 1 or 2 and returns 1. If the flag is 2, the program jumps to its own exit.
  - An inner loop must still be unrolled, within 100 passes. On older kernels, the verifier follows the loop as described above.
- Loops through maps are `TypedStmt::MapLoop`. Userspace blocks read the merged map once and go through all of it.
  - Probes call `bpf_for_each_map_elem(map, callback, &slots, 0)` with a `Callback` of kind `MapElement`, whose BTF prototype has four arguments. It copies the parts of the key and the value into scratch variables before the body runs, so the body can delete the entry.
  - This needs `Target::has_for_each_map_elem()`, which is Linux 5.13 or later according to `uname`.
  - The helper has no limit on passes, so `check_map_loops` refuses a map whose `max_entries` is over `MAX_LONG_LOOP_PASSES`.
  - The variables of such a loop are sized by the types of the map, which later assignments in the script can widen. `check_with_params` therefore repeats the whole check with the maps from the previous one until they stay the same, at most `MAX_PASSES` = 8 times.
- `break` jumps to the end of the innermost loop. If the passes of an unrolled loop contain a `break`, the loop stays a `TypedStmt::Loop` without a counter, so that the jump has an end to go to. A variable that is set in a loop isn't set after it if the loop has a `break` or its bounds aren't constants.

## Maps and values

- Aggregates with keys use a preallocated `PERCPU_HASH`. Those without keys use a `PERCPU_ARRAY` with one entry. If something deletes from a map without keys (`MapInfo.deleted`), it is instead a hash with one entry whose key is 8 zero bytes, because only deleting from a hash reaches every CPU.
- Keys are built in scratch, which is zeroed first. A failed insert increments `errors[map]`, which is shown next to the map. Deleting an entry of a histogram deletes the key of each bucket, in unrolled code.
- `let @m = KIND(N);` sets `MapInfo.declared` after every block is checked (`Checker::apply_map_decls`), because the kind must match what the map holds. `hash` and `lruhash` are for assigned values, and `percpuhash` and `percpulruhash` for aggregates. An aggregate in a shared map would need atomic operations.
- LRU maps evict entries without reporting it, in batches of up to 128 per CPU, so a map can lose entries well before it holds N.
  - For these maps, `errors[CompiledMap.stored]` counts the keys added, less the keys deleted. An insert after a failed lookup adds 1, and a delete that found its key subtracts 1. Assignments look up the key first, but only for these maps.
  - `Session::evicted` compares that number, less what `trunc()` removed, with the number of keys left. If two CPUs add a key at the same time, it is counted twice, so the message says "may".
  - The runtime reads these maps with `BPF_MAP_LOOKUP_BATCH` (Linux 5.6). `BPF_MAP_GET_NEXT_KEY` starts over if its key is gone, so it might never finish.
  - The frames of stacks are never removed from their own map, so a map with stacks in its key can't be LRU.
- The first use of a map decides the kind of its values. The types of its keys are combined from every use: an integer part is signed if any use is, and a string part is as long as the longest use.
- `tseries` has keys like those of a histogram, with `(ktime / interval) % n` as the bucket. On each CPU, a bucket holds a value and the `bpf_ktime_get_ns` time of its last update. If that time is in another interval, the probe starts the bucket again. `maps::merge_tseries` groups the buckets of all CPUs by interval. It drops those that are more than `n` intervals before the latest one of the key, which are left over on CPUs that haven't used the bucket again.
- `min` and `max` keep a value and a flag that says whether it is set on each CPU. `avg` and `stats` keep a sum and a count. `hist`, `lhist` and `llhist` add a `u64` bucket to the key. `protocol::LogLinear::bounds` gives the bounds of `llhist` buckets to both codegen, which compares with them in a binary tree that only jumps forward, and the output.
- Plain values (`@m[k] = expr`) are `MapValue::Value` in a shared `HASH`. Reading one is a `MapRead`, which gives 0 if the entry is missing. The key is built in a separate area of scratch (`lookup_base`). A read inside the key of another read needs an area of its own, up to `MAX_READ_DEPTH` = 4 levels. `@n[k] = @n[k] + 1` isn't atomic across CPUs, as the language reference says.
- Strings as values (`MapValue::Str { len }`, with the length of the longest one assigned) are shared like plain values. For an update, the string is after the key in scratch. A map without keys is a hash whose key is 8 zero bytes. A read copies whole words from the value in the map to the space for the string, which the caller has zeroed.
- In userspace blocks, `Session::read_maps` replaces each `MapRead` and `HasKey` with its value just before the statement runs, starting with the innermost. `maps::encode_key` lays out the key, which can only have integers and strings. Aggregates are merged across CPUs, as for `print()`. Probes can't read aggregates, because they only see the part of their own CPU (`bpf_map_lookup_percpu_elem` needs Linux 5.19).
- The parser turns `self->x` into the map `self->x[tid]`.
- `has_key` runs in probes, while `len` and `print(@m, N)` run in userspace.
- `clear`, `zero` and `trunc` are all `TypedStmt::Clear`, with a different `Keep`. `zero` replaces values with `BPF_EXIST`, so it doesn't bring back entries that a probe deleted.
- `normalize` divides in `Session::snapshot`, and the snapshot says so (`divided_by`).
- `printa` registers a format whose arguments have the types of the key, with that of the value inserted at `value_at`. This is the position of `%@`, or the last if there is none. Each entry is sent as a printf message.
- Hash keys are read through a dispatch on `[u8; N]`, so they are limited to `MAX_KEY_SIZE` = 128 bytes.
- A `delete` can come before the first assignment to its map. The checker goes through the script in order, and skips such a delete the first time (`Checker::deferred`). If there was one, it checks the script again with the maps from the first time (`Checker::later`), which are only used by `delete`.

### Tuples

A tuple has the type `Type::Tuple(&'static [Type])`. `Type::tuple` interns these, so that `Type` stays `Copy`. It leaks one list for each distinct list of elements. The elements are integers and strings, at most `MAX_TUPLE_LEN` = 8 of them, and are laid out like the parts of a key (`Type::size`).

- If a variable or map is assigned tuples in several places, it has the widest of their types (`Type::widen`). Codegen uses the layout of that type (`TypedBlock.var_types`, `MapValue::Tuple`) rather than that of the expression, so tuples are copied from one layout to the other an element at a time (`copy_tuple`).
- A tuple that is written out for a variable is built at the start of scratch and then copied, because its elements can read the variable.
- For a tuple that is written out, the checker replaces `t.N` with that element. Otherwise, `t.N` is a `TypedExprKind::Element` of a variable or map read.
- Maps of tuples are shared hashes. The value is built after the key and read through raw `bpf(2)`, as for strings (`CompiledMap::is_raw`). In userspace, `Session::read_maps` writes out a tuple that it reads as a `TypedExprKind::Tuple`.
- Tuples can't be compared, used as keys, kept by pairs or put in other tuples. `printf` shows them with `%s`, and JSON has them as arrays.

## Strings and formatted values

- Every string in scratch is zero from its first NUL to the end of its space. Comparing strings (`compare_strings`, also used by `strncmp`) relies on this, so any new source of strings must do the same.
- The slot of a string variable fits its longest string, and every assignment zeroes the whole slot. After an `if` or a loop, the checker gives the variable the longest type that any of the paths gave it (`Checker::widen_vars`). If a string is calculated from the variable that it is assigned to, it is built at the start of scratch and then copied.
- `strlen()`, `str_concat()`, `strcontains()` and `strstr()` (`codegen/lower/strings.rs`) are unrolled over words. They have no loops, so they work the same on every kernel.
  - `strlen()` counts the bytes that aren't zero using only arithmetic, and `strstr()` stores its result in scratch and loads it again. If the verifier knew the possible lengths or positions, it would follow the rest of the program once for each of them.
  - A search does an unaligned 8-byte load at every offset, which the verifier allows in map values on x86_64 and arm64.
  - `types::strings::MAX_SEARCH` limits the product of the two lengths, so that the code for one search fits in a jump.
  - If the string to find isn't a literal, it needs a mask for each word, and `string_area` is twice as large to hold them.
  - `memcmp()` is a `StrNcmp` of `Type::Bytes`.
- `path()` is `bpf_d_path`.
  - The verifier must know the type of the pointer. It is therefore loaded directly from the context of the trampoline or iterator (`TypedExprKind::Path`), and never through `bpf_probe_read_kernel`. In an iterator, it can follow one pointer from there with a direct load. Each pointer is checked for null.
  - The helper leaves old bytes after the NUL, which are then zeroed.
  - There is no way to read the kernel's list of functions in which the helper is allowed (`btf_allowlist_d_path`). `VerifierRejected::path_not_allowed` recognizes the refusal and explains it.
- `socket_cookie()` is `bpf_get_socket_cookie`. It is the only helper on the allowlist that can change something other than our maps and output: `__sock_gen_cookie` sets `sk->sk_cookie` if it is 0.
  - As for `path()`, the pointer is loaded directly from the trampoline's context (`TypedExprKind::SocketCookie`).
  - In `fentry` and `fexit`, the verifier checks the type of the pointer, but not that it is valid. The helper reads through it without handling faults, so a bad pointer could crash the host or write to freed memory.
  - The checker therefore only accepts arguments in `fentry`, `retval` in `fexit`, and the `sk` of a `struct socket` reached from one of these. It refuses arguments in `fexit`, which may have been freed, and other members such as `skb->sk`.
  - Codegen skips the call for null and for error pointers (`IS_ERR`).
- `Type::Formatted(User | Ipv4 | Time | Syscall)` is an integer in the kernel, which `runtime/shown.rs` shows as text on the traced host. It is only allowed in map keys and for `%s` in `printf`. The result of `strftime()` can't be a key.
- `usym()` keeps an address together with a tgid, so that the traced host can find the symbol. `syscall()` uses the table of native system call numbers in `arch.rs`. Both are sent as text, in the existing string value.
- `join()` has 16 slots of 64 bytes, which userspace joins. It only works in `printf`.
- `Type::Bytes { len, address }` is for bytes that are copied whole, without masking anything after a NUL (`TypedExprKind::ReadBytes`, from the context of a tracepoint or through a pointer). It is only allowed in map keys and `printf`. `buf()` gives raw bytes (`Value::Bytes`, `%r`, and `{"hex": ...}` in JSON). `ntop()` of an array or struct of 4 or 16 bytes gives an address, which the traced host shows as text.
- `buf(ptr, length, max)` reserves a word for the length and a zeroed, aligned slot of `max` bytes. The helper only reads the limited length. The decoder checks the length again before it uses it.
- `user_field()` gets the offset, width and signedness of an integer field from BTF, and emits a load from user memory.

## Stacks

Stacks don't use the kernel's `STACK_TRACE` map. It refuses a stack if a different one is already in its bucket (`EEXIST`), so it loses stacks long before it is full.

### Recording

- A probe calls `bpf_get_stack` to write the frames to scratch, and calculates a 64-bit hash of all 127 words in unrolled code. The top bit of the hash is always set. The frames are saved under the hash in `stacks`, a `HASH` map.
- `kstack(N)` passes the size of N frames to `bpf_get_stack`, and only hashes those. The rest of the saved value is whatever was in scratch. The type of the map key therefore has N, and userspace reads no further.
- If the top bit of a key word isn't set, the word is the errno. If a hash isn't in `stacks`, the map was full.

### User stacks

- The key of a `ustack` is the hash and then a second word. The low half of that word is the tgid, and the high half identifies the program that the process was running. `usym()` keys are the same, with the address in place of the hash.
- The identity is `(start_boottime / (NSEC_PER_SEC / USER_HZ)) ^ start_code ^ (start_code >> 32)`, truncated to 32 bits. The probe reads both values with `bpf_probe_read_kernel`, from `current->group_leader` and `current->mm`, at offsets that the checker gets from BTF (`TypedScript.image`). The identity is 0 if a field is missing.
- `/proc/PID/stat` has the same two values in fields 22 and 26, so userspace can tell whether a PID is still running the program that a stack came from.
- Pairs store these words when they start, and copy them into keys when they end.

### Build IDs

- With `--build-ids` (`compile_in(.., build_ids)`, `Request.build_ids`), user stacks call `bpf_get_stack` with `BPF_F_USER_STACK | BPF_F_USER_BUILD_ID`. Each frame is then a `struct bpf_stack_build_id` of 32 bytes. It has a status, a 20-byte build ID, and the offset in the file, or the address if the status is 2.
- The values of the stack map and the scratch area grow to 32 × 127 bytes, of which kernel stacks only use the start. The hash covers all 508 words.
- `Compiled.build_ids` tells the runtime how to read them. It uses `raw::get`, because the size of the value varies.
- This is optional because it needs more memory, and the kernel has to look up the build ID of each frame.
- To find the file with a build ID, `runtime/stacks.rs` looks in these places in order:
  1. the symbol tables that it has already read, which each have their build ID
  2. the files of the process
  3. `/usr/lib/debug/.build-id`
  4. up to 20,000 files in `PATH` and the library directories, of which it only reads the notes (`symbols::read_build_id`)

### Naming frames

- `runtime/stacks.rs` names kernel frames from `/proc/kallsyms`. It names user frames from `/proc/PID/maps` and the symbols of the file, and looks for new processes once a second.
- The memory maps of processes are kept by PID and identity. The identity is read both before and after a map, so that a map isn't kept under the wrong program if the process calls exec in between.
- Symbol tables are kept by device and inode. While a process runs, its files are read through `/proc/PID/map_files/`. After that, a path is only used if it leads to the same device and inode.
- Rust and C++ names are demangled.

## ELF and loading

These details apply to the Aya and object versions in [Cargo.toml](../Cargo.toml).
Check them again when updating those dependencies.

- aya-obj finds programs in executable sections with names like `tracepoint/...`. Each program is a `SymbolKind::Text` symbol whose size isn't zero. Legacy maps are in a `maps` section, where each map is a `SymbolKind::Data` symbol for a `bpf_map_def` of at least 20 bytes. The license is in a `license` section. Programs without callbacks need no `.BTF` section.
- For map relocations, aya only checks the target symbol. Use `R_BPF_64_64` on the `ld_imm64`. The object crate writes BPF relocations as REL, with the addend in the data of the section, so the addend must always be 0.
- Before Linux 5.11, aya raises `RLIMIT_MEMLOCK` to unlimited if it gets EPERM. We first raise it by what the run needs (`runtime/memlock.rs`), so it stays limited unless that isn't enough.
- aya's typed maps need the size of the key at compile time, so the runtime dispatches on it. Pair maps and maps of strings have values of varying sizes, and use raw `bpf(2)` (`runtime/raw.rs`).
- The BTF code in aya-obj is private to that crate, so we have our own `btf`.
- A callback is an `ld_imm64` with an `R_BPF_64_64` relocation to a `Text` symbol in `.text`. aya-obj then links that function after the program's instructions, and sets `BPF_PSEUDO_FUNC` with the relative offset (`Insn::LoadFunc`).
  - The kernel requires BTF func_info for a program that passes a callback ("missing btf func_info"), and a static FUNC for the callback itself.
  - If there are callbacks, `elf.rs` therefore writes a minimal `.BTF`, with `long`, `void *`, one FUNC for programs and one for callbacks. It also writes a `.BTF.ext` with func_info for `.text` and the section of every program. All of them need it, because aya-obj refuses to link a function if only one of the function and the program has func_info (`FunctionInfoMismatch`).
  - Without callbacks, no BTF is written.

## Kernel differences

- Some stable kernels have a bad backport of "tracing: perf: Fix stale head for perf syscall tracing" (Ubuntu's 7.0 since 7.0.0-38, and 7.1.6 and later). On these, some BPF programs on `syscalls:sys_enter_*` events only run on CPU 0.
  - It affects events that read user memory, which have a `__data_loc ... __NAME_val` field. Examples are openat, write and execve, but not read or close.
  - `runtime/syscall_entry.rs` tests for this. It attaches a probe to `sys_enter_openat` that only matches its own thread, and calls `openat` on each allowed CPU.
  - `run` does this test before it attaches a script with such a tracepoint. It sends a `Message::Warning` (`syscall-entry-cpus`), which the output repeats after the results. `doctor` also reports it.
  - The test VMs are pinned to 7.0.0-34, which doesn't have the problem.
- The kernel reuses the elements of a per-CPU hash after a `delete`. Kernels without "bpf: Zero-fill re-used per-cpu map element" (5.10, backported to some stable kernels) leave the old values of other CPUs in place, so counts after a delete can be too high. `doctor` warns about this on 5.8 and 5.9.
- Linux 6.8 adds the stack of a `bpf_loop` callback to that of its program, each rounded up to 32 bytes, and refuses a total of more than 512 bytes ("combined stack size of 2 calls is 544. Too large"). Ubuntu's 7.0.0-34 accepts the same program. Codegen and `codegen::validate` both apply the rule from 6.8.
- Tracepoint links are tied to file descriptors, so they detach when the process exits.
- `fentry` needs Linux 5.5 on x86_64 and 6.0 on arm64. ENOTSUPP (524) when loading is reported as a clear error.
- User strings that are read when a system call starts can be empty if their page isn't in memory yet.
- dash, which is the `sh` of Debian and Ubuntu, forks even for a single command given to `sh -c`.
