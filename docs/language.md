# The scry language

A scry script is a list of probe blocks. Each block names where to attach,
an optional predicate, and statements to run each time the probe fires:

```
tracepoint:syscalls:sys_enter_openat /pid != 1/ {
    @opens[comm] = count();
}
```

The language is close to bpftrace's, but it is not compatible with it, and
it covers less so far. This page describes what works today. `scry check`
compiles a script without running it, and points at anything that isn't
supported yet.

Comments are written as `// to the end of the line` or `/* blocks */`. If the
first line starts with `#!`, it is ignored, so scripts can be made executable.

## Probes

| Probe | Fires |
|---|---|
| `tracepoint:CATEGORY:NAME` | When the kernel passes that tracepoint. `scry probes` lists them |
| `rawtracepoint:NAME` | The same, but with the arguments that the kernel passes to the tracepoint: see [Raw tracepoints](#raw-tracepoints) |
| `kprobe:FUNCTION` | When a kernel function is called. `kprobe:MODULE:FUNCTION` names its [module](#kernel-functions), here and in the next two |
| `kretprobe:FUNCTION` | When a kernel function returns |
| `fentry:FUNCTION`, `fexit:FUNCTION` | The same as `kprobe` and `kretprobe`, but through a BPF trampoline. This is cheaper, and `fexit` can read the arguments as well as the return value |
| `fentry:bpf:NAME`, `fexit:bpf:NAME` | When a BPF program that is loaded already runs or returns: see [BPF programs](#bpf-programs) |
| `uprobe:FILE:FUNCTION` | When a function in a program or library is called |
| `uretprobe:FILE:FUNCTION` | When it returns |
| `kprobe:FUNCTION+OFFSET`, `uprobe:FILE:FUNCTION+OFFSET`, `uprobe:FILE:0xADDRESS` | When the code there runs: see [Inside functions](#inside-functions) |
| `usdt:FILE:PROVIDER:NAME` | When a program passes a USDT probe it declares. `usdt:FILE:NAME` matches any provider |
| `profile:hz:N` | N times a second on every CPU, at most 1000. Also `profile:ms:N`, `profile:us:N`, `profile:s:N` and `profile:99hz` |
| `software:EVENT:N` | Once for every N times that an event counted by the kernel happens on a CPU, such as `page-faults`: see [Counted events](#counted-events) |
| `hardware:EVENT:N` | The same, for events counted by the CPU, such as `cache-misses` |
| `iter:task`, `iter:task_file`, `iter:task_vma` | Once for each thread, open file or memory mapping that exists when the run starts: see [Iterators](#iterators) |
| `NAME:end` | When pair `NAME` ends: see [Pairs](#pairs) |
| `BEGIN` | Once, before the other probes start |
| `END` | Once, after they stop |
| `interval:s:N`, `interval:ms:N` | Every N seconds or milliseconds, from 10ms to 24 hours. Also written `interval:5s` |

Each kind also has a short name, as in `k:vfs_read`. They are `k` (kprobe),
`kr` (kretprobe), `f` (fentry), `fr` (fexit), `t` (tracepoint), `rt`
(rawtracepoint), `u` (uprobe), `ur` (uretprobe), `U` (usdt), `p` (profile),
`s` (software), `h` (hardware), `it` (iter) and `i` (interval). `check` shows
the full names, and `scry probes` accepts the short ones too.

A block can name several probes, separated by commas:

```
tracepoint:sched:sched_process_fork, tracepoint:sched:sched_process_exit {
    @[probe] = count();
}
```

A tracepoint can have the wildcards `*` and `?` in its category or name.
`tracepoint:syscalls:sys_enter_open*` attaches to every match. Kernel
functions, user functions and USDT probes can have wildcards too, as in
`kprobe:vfs_*` and `uprobe:/usr/bin/bash:read*`. A script can attach to at
most 100 probes, unless `--max-probes` allows more.

A block can mix kinds of probes, as in `kprobe:vfs_read,
tracepoint:syscalls:sys_enter_read`. Its predicate and actions are checked
against each probe, so `args.fd` works only if every probe has an `fd`.

`BEGIN`, `END` and `interval` blocks run in scry itself rather than in the
kernel. They can't read anything about a traced event, such as `pid`, `comm`
or `args`.

## Predicates

`/expression/` after the probes runs the block only when the expression is
non-zero:

```
tracepoint:syscalls:sys_enter_openat /str(args.filename) == "/etc/passwd"/ {
    printf("%d %s\n", pid, comm);
}
```

Inside a block, `if` chooses between statements:

```
kretprobe:vfs_read {
    if (retval < 0) {
        @errors[comm] = count();
    } else if (retval == 0) {
        @eof[comm] = count();
    } else {
        @bytes[comm] = sum(retval);
    }
}
```

The braces are required. A variable set on only one side of an `if` can't
be read after it, unless the other side always calls `exit()` or `break`.

`for $i in START..END { ... }` runs its body once for each value from
`START` up to, but not including, `END`:

```
// read() on x86_64: the fd, the buffer and the count
tracepoint:raw_syscalls:sys_enter /args.id == 0/ {
    for $i in 0..3 { @args[$i] = hist(args.args[$i]); }
}
```

`START` and `END` are evaluated once, before the first pass, and `$i` can't be
set. The kernel's verifier must be able to tell that every loop ends. On Linux
5.17 and later, and in `BEGIN`, `END` and `interval` blocks, a loop runs its
body at most 10,000 times. On older kernels, the verifier follows each pass,
so a body can only run 100 times. For nested loops, their passes are
multiplied. How a loop runs depends on its bounds:

- If `START` and `END` are constants, such as numbers or script arguments,
  each pass gets its own code, in which `$i` is a constant. This works for up
  to 100 passes, including the passes of the loops around it. On older
  kernels, a longer loop with constant bounds is refused.
- Otherwise it runs as a real loop, and `$i` is a variable. On 5.17 and later,
  the kernel's `bpf_loop` runs it, and the verifier checks its body once.
  - It stops after 10,000 passes, or after 100 on older kernels. On older
    kernels, the limit is lower if there are loops with constant bounds around
    it or inside it. For example, a loop inside `for $j in 0..4` has at most
    25 passes.
  - If a loop is stopped before its end, this is counted, and the count is
    printed when the run stops (`cut_loops` in JSON).
  - A real loop can't be inside another one. A loop inside it must have
    constant bounds and few enough passes to get code for each.

Each pass runs in the probe, every time the probe fires, so a long loop on
a busy probe slows the traced system down.

```
// The length of each process's name: a constant loop with `break`.
kprobe:vfs_read {
    $len = 0;
    for $i in 0..16 {
        if (curtask->comm[$i] == 0) { break; }
        $len += 1;
    }
    @name_len[$len] = count();
}

// Which of read()'s arguments are 0, up to a number worked out per event.
tracepoint:raw_syscalls:sys_enter /args.id == 0/ {
    $n = args.args[2] > 3 ? 3 : args.args[2];
    for $i in 0..$n {
        if (args.args[$i] == 0) { @zero_arg[$i] = count(); }
    }
}
```

`break` leaves the innermost loop, and `continue` starts its next pass.
`return` leaves the block. In a pair's `NAME:end` block, it only leaves that
block.

A variable that is set in a loop can't be read after it if the loop has a
`break` or its bounds aren't constants, because the loop might not have run at
all. A variable that is set after a `continue` can't be read after that pass.

The verifier can still refuse a loop with a long body, especially one that
compares many strings. scry then says so. A shorter loop or a simpler body
helps.

A block without a predicate gets a `busy-probe` warning if its probe fires
very often, such as `raw_syscalls:sys_enter`, `sched:sched_switch` or
`kprobe:kfree`. Such a block runs on every event on the host. To avoid this,
add a predicate, use `-p PID`, or choose a narrower probe.

## Probe groups and filters

`probeset NAME = ...` names a list of probes, and `filter NAME = ...` names a
condition. Use a group wherever a probe can go, and a filter in any
predicate:

```
probeset reads = tracepoint:syscalls:sys_enter_read, tracepoint:syscalls:sys_enter_pread64
probeset read_ends = tracepoint:syscalls:sys_exit_read, tracepoint:syscalls:sys_exit_pread64
filter pg = comm == "postgres" && pid != 1

reads /pg/ { @calls[probe] = count(); }
reads /pg && args.count > 65536/ { @big[comm] = count(); }

pair read[tid] = reads /pg/ -> read_ends
read:end /pg/ { @us = hist(read.ns / 1000); }
```

- A group can include other groups and wildcards, and mix kinds of
  probes. Using it is the same as writing its probes out, so `reads,
  kprobe:vfs_read { ... }` works too.
- A filter is an expression, combined with others by `&&`, `||` and `!`,
  and can use other filters. It is checked where it is used, against those
  probes: `filter big = args.count > 65536` works on probes that have a
  `count`, and is an error naming the probe on one that doesn't.
- Filters go in predicates only, including a pair's start and `NAME:end`
  blocks. A pair's end can't have a predicate, so it can't have a filter
  either.
- A group is only a list: it can't have a predicate of its own. Use a
  filter in each block instead.
- Groups, filters, [macros](#macros) and pairs share one set of names. These
  can't be the names of builtins, such as `comm`. Each must be declared above
  where it is used.

`check` shows the probes that each group was replaced with.

## Macros

`macro NAME(PARAMETERS) { ... }` names statements to use in several blocks:

```
macro time($since, unit, @into) {
    if ($since != 0) { @into[comm] = hist((nsecs - $since) / unit); }
}
macro is_big(size) { size > 65536 }

tracepoint:syscalls:sys_enter_read /is_big(args.count)/ { @start[tid] = nsecs; }
tracepoint:syscalls:sys_exit_read {
    $since = @start[tid];
    time($since, 1000, @us);
    delete(@start[tid]);
}
```

The way a parameter is written says what it accepts:

| Parameter | Takes |
|---|---|
| `$x` | A variable of the block, which the macro can also set |
| `x` | An expression, evaluated each time the macro mentions it |
| `@x` | A map, without a key |

- The value of a macro is its last expression, if no `;` follows it, as in
  `macro next($n) { $n += 1; $n }`. If the macro is used as a statement, its
  value is ignored. A call such as `printf(...)` still runs.
- The other statements of a macro run before the statement that uses it. A
  macro that has any can't be used in a predicate, after `&&` or `||`, or in
  the branches of `?:`, because they would run even if the value isn't needed.
- Other variables in a macro belong to the macro. They are new for each use,
  and can't clash with those of the block. Maps that aren't parameters are the
  script's maps.
- `break` and `continue` only work for loops inside the macro, and a macro
  can't `return`.
- Each use copies the macro, so it is checked against the probes of the
  block that uses it. Errors point into the macro and say where it was
  used. A macro can use those declared above it, but not itself.

## Importing files

`import "FILE.scry";` outside any block reads another script in its place:

```
import "lib/disks.scry";

big_reads /slow(args.sector)/ { @[comm] = count(); }
```

- Everything in the file is used as if it were written there: probe
  groups, filters, macros, pairs, map declarations and blocks, which run
  like the script's own. What it declares can be used after the import.
- The path is relative to the file that has the import, or to the current
  directory for `-e` and stdin. An imported file can import others, up to
  64 in all, and together with the script they can be at most 1 MiB.
- Each file is imported once. A file that is imported again, or that
  imports itself, is an error.
- scry may run the script as root, so it refuses a file that any user can
  write to, or that is in a directory any user can write to, such as
  `/tmp`. A directory of your own inside `/tmp` is fine.
- Only `*.scry` files can be imported. C headers aren't needed: scry knows
  the kernel's types.
- With `--host`, the files are read on your machine and sent with the
  script. Errors name the file they are in, and the plan hash covers what
  the files say.

## Values

There are two types: 64-bit integers, signed or unsigned, and strings.
Tuples keep several of them together.

- Integer literals: `42`, `0x2a`, `1_000_000`. A literal is signed unless
  it is too large for a signed 64-bit integer. `true` is 1 and `false` is 0.
- Times: a decimal number with a unit, `ns`, `us`, `ms`, `s`, `m`, `h` or
  `d`, is that many nanoseconds, as in `nsecs - @start[tid] > 10ms`.
- String literals: `"text"`, with the escapes `\n`, `\t`, `\r`, `\\`,
  `\"`, `\x41` (one or two hex digits) and `\101` or `\0` (one to three
  octal digits). Strings hold text, so an escape must be ASCII, at most
  `\x7f`.
- Strings can be compared with `==` and `!=`, and used as map keys and
  `printf` arguments.

### Builtins

| Name | Value |
|---|---|
| `pid` | The process ID (thread group ID) of the task that hit the probe |
| `tid` | Its thread ID |
| `pid(curr_ns)`, `tid(curr_ns)` | The same IDs in scry's own PID namespace, such as that of a container that scry runs in. They are 0 for a task outside it. `pid(init)` and `tid(init)` are the same as `pid` and `tid` |
| `ppid` | Its parent's process ID |
| `pcomm` | Its parent's name |
| `leader_tid`, `leader_comm` | The thread ID and name of its thread group's leader, the process's first thread |
| `uid`, `gid` | Its user and group IDs |
| `username` | Its user's name, from the traced host's `/etc/passwd`. See below |
| `comm` | Its name, up to 15 characters |
| `cgroup` | Its cgroup v2 ID, as in `/sys/fs/cgroup` inode numbers. `cgroup_path(cgroup)` shows its path |
| `curtask` | Its `struct task_struct *`, for reading members: `curtask->prio` |
| `nsecs` | Nanoseconds since boot (`CLOCK_MONOTONIC`, which stops during suspend) |
| `elapsed` | Nanoseconds since the run started |
| `probe` | The probe that fired, such as `tracepoint:sched:sched_switch`, or `BEGIN` |
| `func` | The traced function, in `kprobe`, `kretprobe`, `fentry`, `fexit`, `uprobe` and `uretprobe` blocks |
| `retval` | The return value, in `kretprobe`, `fexit` and `uretprobe` blocks |
| `cpu` | The CPU the probe fired on |
| `numaid` | The NUMA node of that CPU |
| `ncpus` | How many CPUs the host could have, including those that are offline. This is a constant, so `BEGIN`, `END` and `interval` blocks can use it too |
| `jiffies` | The kernel's clock ticks since boot. Linux 5.10 and later |
| `cpid` | The process ID of the command started by `run -c`. It works in every block. A script that uses it needs `-c` |
| `rand` | A pseudo-random number from 0 to 2^32 - 1, not for anything secret |
| `kstack` | The kernel stack, as a map key. `kstack(8)`, `kstack(perf)` and `kstack(raw)` keep fewer frames or show them differently; see [Stacks](#stacks) |
| `ustack` | The user stack, as a map key, with the same forms |

`run -p PID` and `check -p PID` trace only one process. For any other process,
every kernel probe returns before it does anything else. This is cheaper than
a `/pid == N/` predicate, and can't be forgotten in one of the blocks.

`run -c CMD` starts `CMD` and traces only that process, in the same way. The
command waits until the probes are attached and `BEGIN` has run. When it
exits, the run stops and shows its exit status. If the run stops first, the
command gets SIGTERM, and SIGKILL a second later. If scry itself is killed,
the kernel kills the command with SIGKILL. `-c` only works on this machine,
not with `--host`.

A plain command such as `-c 'tar xf big.tar'` runs directly, so the traced
process is `tar`. A command with shell syntax (quotes, `$`, globs,
redirections, `;`, `|`, `&&` or a leading `X=1`) runs under `sh -c`. The
traced process is then that shell. The programs that it starts are its
children, which aren't traced.

`pid`, `tid` and `ppid` are the IDs in the kernel's initial PID namespace,
which differ from those inside a container. `ppid`, `pcomm`, `leader_tid`,
`leader_comm` and `curtask` need the kernel's BTF.

If scry itself runs in a container, `-p` takes the ID that the process has in
that container. It only matches processes in the container's own PID
namespace, and not those of a container nested in it. `-c` and leaving out
scry's own processes work in the same way. `cpid` is then also the ID inside
the container, unlike `pid`.

`BEGIN`, `END` and `interval` blocks run in scry itself and not for a traced
task. They can only use a few of the builtins: `probe`, `nsecs`, `elapsed`,
`ncpus` and `cpid`.

### Tracepoint arguments

`args.NAME` reads a tracepoint's field. `scry probes -v 'CATEGORY:NAME'`
lists the fields and their types. Integer fields keep their size and
signedness. `char` arrays, such as `args.comm`, are strings, and so are
dynamic strings (`__data_loc char[]`), such as `sched_process_exec`'s
`args.filename`: scry reads up to 64 bytes of them. Other arrays are
indexed, as in `raw_syscalls:sys_enter`'s `args.args[1]`, or copied whole
with `buf()`. A `char` array can be indexed too, giving the byte. A
constant index is checked against the array's length; one worked out when
the probe runs, such as `args.args[$i]`, reads as 0 when it is past the
end.

When a block has several tracepoints, a field must be at the same place with
the same type in all of them.

Some kernels lose `syscalls:sys_enter_*` events. Ubuntu's 7.0 kernels from
7.0.0-38, and 7.1.6 and later, run probes on the entry of system calls whose
events read user memory, such as `openat`, `write` and `execve`, on one CPU
only. Before attaching such a probe, scry tests the kernel, by attaching
one to `sys_enter_openat` for a moment and calling `openat` on each CPU. If
it misses calls, the run warns, before it starts and again after the
results (`syscall-entry-cpus` in JSON). `scry doctor` runs the same test.
On those kernels, `raw_syscalls:sys_enter` with a check of `args.id`,
kprobes, and `sys_exit_*` tracepoints still see every call.

### Raw tracepoints

The `args` of a tracepoint are the fields of a record that the kernel makes
for it, which leaves some things out. `rawtracepoint:NAME` instead gets the
arguments that the kernel passes to the tracepoint, which are often pointers
to its own structs. It also costs less, because no record is made:

```
rawtracepoint:sched_switch /args.prev->pid != 0/ {
    @[args.prev->comm, args.prev->prio] = count();
}
```

The name has no category. `scry probes -v 'rawtracepoint:sched_*'` lists
them, with their arguments, which come from the kernel's BTF, or its
module's. On Linux 5.8 and 5.9 most have no names there, so they are
`args.arg0`, `args.arg1` and so on. The arguments differ between kernel
versions more often than a tracepoint's fields do.

System calls have only `rawtracepoint:sys_enter` and `sys_exit`, whose
registers are in `args.regs`. Each tracepoint gets its own program, as with
`fentry`.

### Kernel functions

Kernel function probes read their types from the kernel's BTF
(`/sys/kernel/btf/vmlinux`), so `args` and `retval` are typed as the
kernel declares them. `scry probes -v 'fexit:vfs_read'` lists them.

| Probe | `args.NAME` | `retval` |
|---|---|---|
| `kprobe` | The first six arguments (eight on aarch64), from registers | |
| `kretprobe` | | Yes |
| `fentry` | Every argument | |
| `fexit` | Every argument | Yes |

A kretprobe can't see the arguments, because the registers that held them
are reused by the time the function returns; `fexit` can.

`fentry` and `fexit` need Linux 6.0 or later on aarch64. Each function they
trace gets its own program, so a wildcard loads one program per match.
`scry doctor` says whether they are available.

Functions in kernel modules work with `kprobe` and `kretprobe`, named as
any other function: `kprobe:nf_conntrack_in`. Their types come from the
module's own BTF (`/sys/kernel/btf/MODULE`), which includes the module's
structs, so a cast such as `(struct virtio_blk *)` works too. Wildcards and
`scry probes` include the functions of modules with BTF. A module
without BTF (a kernel built without `CONFIG_DEBUG_INFO_BTF_MODULES`) can
still be traced by function name, without `args` or `retval`; `fentry` and
`fexit` work on module functions only when the module has BTF.

`kprobe:MODULE:FUNCTION` names the module as well, for `kretprobe`, `fentry`
and `fexit` too: `kprobe:nf_conntrack:*` is every function of that module,
with or without BTF, and a function that two modules have is the one in the
module named. `vmlinux` is the kernel itself. It is an error if the module
isn't loaded or has no such function. `scry probes 'kprobe:nf_conntrack:*'`
lists them.

A pair keeps a pointer to one of a module's own structs as a plain number.

### BPF programs

`fentry:bpf:NAME` and `fexit:bpf:NAME` trace the BPF programs other tools have
loaded, such as how often a network filter runs and how long it takes:

```
pair filter[cpu] = fentry:bpf:xdp_filter -> fexit:bpf:xdp_filter
filter:end { @ns = hist(filter.ns); }
```

- `NAME` is a function's name in the program's source, which can be a function
  the program calls, and can have wildcards. `fentry:bpf:ID:NAME` names one
  program by its ID, and `probe` shows the ID. `scry probes 'fentry:bpf:*'`
  lists them, as root.
- Programs are found when the run starts: one loaded later isn't traced.
- Only programs with BTF have names to attach to. The kernel doesn't let
  a tracing program (fentry, fexit, iterators and some raw tracepoints) trace
  another.
- There is no `args` or `retval`: the kernel passes a program's arguments in one
  of two ways and doesn't say which.

### Kernel structs

A pointer from a kernel function, or a struct reached through one, can be
followed to its members with `->` or `.` (either follows a pointer):

```
fentry:vfs_open {
    @opens[comm, str(args.path->dentry->d_name.name)] = count();
}
```

- Integer and enum members keep their size and signedness. Pointers are
  addresses, which can be compared with 0 or passed to `str()`.
- An enum is a number, but `printf`'s `%s` and `print()` show the name the
  enum gives its value, as in `printf("%s\n", args.mode)` showing
  `HRTIMER_MODE_REL` in `kprobe:hrtimer_nanosleep`. A value the enum
  doesn't name, such as flags combined, shows as the number.
- `char` arrays are strings.
- `x[i]` reads element `i` of an array, or through a pointer as C does,
  as in `args.file->f_path.dentry->d_name.name[0]`. A constant index is
  checked against an array's length. Any other integer works too, such as
  `curtask->comm[$i]`: past an array's end it reads as 0, or as an empty
  string for an array of strings. Through a pointer nothing is checked, as
  in C, but a read that faults gives 0.
- Each pointer is read with `bpf_probe_read_kernel`, so a NULL pointer along
  the way gives 0 rather than an error.
- Member offsets come from the traced host's own BTF, since scry compiles
  on that host.
- Bitfields read as integers of their own width, signed if their type is.

A cast gives a kernel address a type, so a `void *` or an integer can be
followed too:

```
tracepoint:skb:kfree_skb {
    @dropped_bytes = sum(((struct sk_buff *)args.skbaddr)->len);
}
```

Only pointers to structs can be cast to, written `(struct NAME *)`, with the
struct as the traced host's BTF has it. A cast reads kernel memory. Probes
whose pointers are to user memory (`uprobe`, `uretprobe`, `usdt`, and
`syscalls` tracepoints) refuse one unless it says whose memory it is in,
as below.

### User and kernel memory

scry decides from where a pointer came whether it points to the kernel's
memory or the process's. You can also say which it is. `uptr(p)` says that `p`
is an address in the process's memory, and `kptr(p)` that it is one in the
kernel's. This works for `str()`, `buf()`, `macaddr()`, `join()` and `->`, and
`p` can be any integer or pointer.

```
kprobe:do_sys_openat2 { @[str(uptr(args.filename))] = count(); }
tracepoint:syscalls:sys_enter_clock_nanosleep {
    @[((struct __kernel_timespec *)uptr(args.rqtp))->tv_sec] = count();
}
```

A pointer that is read from user memory is assumed to be a user pointer too,
so `uptr(p)->a->b` reads the process's memory at each step. The structs are
still the kernel's, so this only works for those that it shares with programs.
Reading the wrong kind of memory gives zeros or an empty string.

### User programs

`uprobe` and `uretprobe` name a file and a function. The file can be an
absolute path, a program in `PATH` (`bash`), or a library (`libc`). Libraries
are looked up in the dynamic linker's cache, `/etc/ld.so.cache`, and then in
the usual library directories. A full library name such as `libssl.so.3`
matches only that name, so another installed ABI can't take its place.
Functions come from the symbol tables of the file, so a stripped program only
has the functions that it exports. `scry probes 'uprobe:bash:*'` lists them.

An absolute path can have wildcards too, each matching within one part of
the path: `uprobe:/opt/app/lib/lib*.so:*publish*` attaches to the matching
functions in every matching library. Only ELF files count, so a `libc.so`
that is a linker script is passed over, and a library and a symlink to it
are one file. A pattern may match up to 256 files. `usdt` probes take such
paths as well, and so does `scry probes`.

User programs have no types that scry can read, so their arguments are the
registers that they are passed in: `args.arg0` to `args.arg5` (`arg7` on
aarch64), as unsigned 64-bit values. `retval` is a signed 64-bit value, so a
function that returns a 32-bit `int` needs a cast: `(int32)retval`.
`str(args.arg0)` and `str(retval)` read user memory.

`usdt` probes are declared in a program's `.note.stapsdt` notes, as
`sys/sdt.h` writes them; `scry probes 'usdt:/path/to/program'` lists
them. Their arguments, `args.arg0` and on, have the size and signedness the
note gives, and are read from the registers or memory it names. An
argument in a variable, such as `8@mp_(%rip)`, is found through the file's
symbols, or else its debug symbols in `/usr/lib/debug/.build-id`, if they
are installed; without either, the argument can't be read, though the
probe's others can. A probe written into several places in the file
attaches at each.

Some probes are guarded by a semaphore: a counter in the program that its
code checks before preparing the probe's arguments, so a probe nobody
traces costs nothing. For these, scry asks the kernel to raise the
semaphore while the probe is attached, as other tracers do. The kernel
raises it in every process using the file, including ones started during
the run, and lowers it when the probe detaches, also if scry is killed.
That is the only way scry changes a traced process, and `check` and
`run` warn when it applies (`usdt-semaphore`).

### Inside functions

A kprobe or uprobe can attach to an instruction inside a function, as
`kprobe:vfs_read+0x1f` or `uprobe:bash:readline+31`, with an offset in bytes
from the function's start. That is how a stack frame shows a place, but
a frame's address is the one after the call. `uprobe:FILE:0xADDRESS` names an
address in the file, as `objdump -d` and `nm` show it, rather than one in a
running process:

```
kprobe:vfs_read+0x1f { @[reg("rax")] = count(); }
```

`args` isn't available there, since the registers that held the arguments may
hold something else by then; `reg()` reads them as they are. `func` is the
function's name. Return probes, `fentry` and `fexit` have no offsets.

The offset must be inside the function, and an instruction must start there.
A breakpoint in the middle of a program's instruction would make it do
something else, so scry decodes the function to check, and refuses the
probe if it can't tell. That needs the function's symbol or the file's unwind
table (`.eh_frame_hdr`), which stripped programs keep. For a kprobe, the
kernel checks this when the probe attaches, so `check` doesn't report it.

### Counted events

`software` and `hardware` probes run once for every N events on a CPU, in
whatever was running when the Nth happened, so they show where events come
from without the cost of seeing each one:

```
hardware:cache-misses:1000000 { @[comm, kstack(5)] = count(); }
```

Each time the block runs, it stands for about N events. Without N, the event
has a default period, which `check` and `scry probes 'software:'` show. These
are the events, with the other names that some have:

| Software | Default N |
|---|---|
| `cpu-clock` (`cpu`), `task-clock` | 1000000 nanoseconds, which is also the least |
| `page-faults` (`faults`), `minor-faults` | 100 |
| `context-switches` (`cs`), `cgroup-switches` (Linux 5.13) | 1000 |
| `major-faults`, `cpu-migrations` (`migrations`), `alignment-faults`, `emulation-faults` | 1 |

| Hardware | Default N |
|---|---|
| `cpu-cycles` (`cycles`), `instructions`, `ref-cycles` | 1000000 |
| `cache-references`, `cache-misses` | 1000000 |
| `branch-instructions` (`branches`), `branch-misses`, `bus-cycles` | 100000 |
| `stalled-cycles-frontend` (`frontend-stalls`), `stalled-cycles-backend` (`backend-stalls`) | 1000000 |

If N is a tenth of the default or less, there is a `busy-probe` warning,
unless the block has a predicate. The kernel also stops counting hardware
events for a moment if they come too fast, so a small N can miss some. Which
hardware events are available depends on the CPU. Most virtual machines have
none. The run then fails when it attaches the probe, and says why.

These probes have no `args`.

### Iterators

`iter` probes show what is there now rather than what happens. The kernel
runs the block once for each thing of a kind:

| Probe | Once for each | `args` |
|---|---|---|
| `iter:task` | Thread | `task` |
| `iter:task_file` | Open file of each process | `task`, `fd`, `file` |
| `iter:task_vma` (Linux 5.12) | Memory mapping of each process | `task`, `vma` |

```
iter:task_file { @open[args.task->comm, args.task->tgid] = count(); }
```

They run once, in the order in which they are written. This is after `BEGIN`
and after the other probes are attached, but before a `-c` command starts. If
there is nothing else to wait for, the run then stops. The tasks, files and
mappings can change while the kernel goes through them, so the result isn't a
snapshot of one moment.

The block runs in scry's own process, so `pid`, `comm`, `kstack`, `self->`
and others about the current task are refused. Use `args.task`:
`args.task->tgid` is the process ID, `args.task->pid` the thread ID and
`args.task->comm` the name. `-p` keeps only that process's things, and scry's
own processes aren't left out.

`path(args.file->f_path)` is an open file's path, and
`path(args.vma->vm_file->f_path)` a mapping's, empty if it has no file.
[`path()`](#path) works here from Linux 5.12.

### Stacks

`kstack` and `ustack` are the stacks of the task that hit the probe, up to
127 frames. Use them as map keys directly or capture them at the start
of a [pair](#pairs) for use as keys at completion.

```
profile:hz:99 /pid != 0/ {
    @[comm, kstack, ustack] = count();
}
```

`kstack(8)` keeps only the 8 innermost frames, which costs less in the probe
and counts stacks that differ further out together. `kstack(perf)` shows
each frame as `perf script` does, its address first, as in
`ffffffff81a3c1d5 vfs_read+0x15 ([kernel.kallsyms])`, and `kstack(raw)`
shows the address alone. `kstack(perf, 8)` does both. `ustack` takes the
same. Stacks kept or shown differently can't be in one map. With
`--build-ids`, frames recorded by build ID have no address to show.

The kernel keeps each stack's frames in a map that `--map-entries` sizes; a
stack that doesn't fit, or that the kernel couldn't walk, is printed as
lost, with the reason. Frames are named on the traced host when the map is
read: kernel frames from `/proc/kallsyms`, and user frames from the
process's memory map and the symbols of its files, with Rust and C++ names
demangled. While the run goes on, scry reads the memory map of each
process with a user stack about once a second, so a process that exits
before the end still gets names. One that lives less than that shows
addresses. A stack also records which program its process was running,
so after an `exec`, or when another process reuses the ID, its frames
are named from the memory map it had then, or shown as addresses if that
wasn't read. Files are told apart by device and inode, so programs at the
same path in two containers each get their own names. User stacks are
walked through frame pointers, so code built without them gives short
stacks.

`--build-ids` names the stacks of processes too short-lived for that,
such as each `ls` a script runs. The kernel then records each user frame
as its file's build ID and an offset in it, and scry finds the file with
that ID: one it has already read, the debug symbols in
`/usr/lib/debug/.build-id`, or else one of the programs and libraries in
`PATH` and the usual library directories. A frame in a file it can't find
shows the offset and the build ID. It is off by default, since it takes
four times the memory for stacks and a lookup for every frame of every
stack. A frame the kernel couldn't get a build ID for, which can happen
when the file isn't in the page cache, is named as without the flag.

`scry run --folded` prints maps of counts and sums as folded stacks, the
input of flame graph tools such as `flamegraph.pl`, inferno and
speedscope: one line per key, its parts separated by `;`, then the count.
`scry flamegraph` runs a sampling script like the one above and draws the
result as an SVG itself.

```
bash;_start;main;read;entry_SYSCALL_64;do_syscall_64;ksys_read 37
```

Stacks are reversed so each starts at its root, and other key parts, such
as `comm`, are one frame each, in the order the key gives them. A frame
keeps only its function's name, so keys that differ only in offsets add
up into one line. A frame without a name becomes its file in brackets,
or `[unknown]`; a lost stack becomes `[lost stack]`. `;` in traced text
becomes `:`. With more than one such map, each line starts with the
map's name. Everything else, including `printf` output and other maps,
goes to stderr.

### Kernel load averages

In `interval`, `BEGIN` and `END`, `kglobal("avenrun", 0)` reads the one-minute
load average in units of 1/2048. The literal indices 1 and 2 select five
and fifteen minutes. Each block execution takes one snapshot through Linux
`sysinfo`. Only this named array is available. See [loads](../examples/tools/loads.scry).

### `str()`

`str(ptr)` reads a NUL-terminated string from a pointer argument, up to 64
bytes; `str(ptr, n)` reads up to `n` bytes, at most 256. Pointers from
`syscalls:*` tracepoints are read as user memory, and others as kernel
memory, as are pointers from kernel functions. A string read when a system
call starts can come back empty if its page hasn't been touched yet.

`join(ptr)` reads an array of string pointers, such as `execve`'s
`args.argv`, and joins the strings with spaces: up to 16 of them, each cut
to 63 bytes, stopping at the first null pointer. It can only be a `printf`
`%s` argument.

```
tracepoint:syscalls:sys_enter_execve { printf("%d %s\n", pid, join(args.argv)); }
```

`strncmp(a, b, n)` compares the first `n` bytes of two strings, as C's
does, but only for equality: it is 0 if they match and 1 if not. `n` must be
a constant. A string shorter than `n` doesn't match a longer one.

```
tracepoint:sched:sched_process_exec /strncmp(comm, "python", 6) == 0/ { ... }
```

These work on strings, and like `strncmp()` in every kind of block:

| Function | Value |
|---|---|
| `strlen(s)` | How many bytes `s` has, not counting its NUL |
| `strcontains(s, find)` | 1 if `find` is somewhere in `s`, else 0 |
| `strstr(s, find)` | Where `find` first is in `s`, counting bytes from 0, or -1 if it isn't there |
| `str_concat(a, b)` | `a` with `b` after it |

```
tracepoint:syscalls:sys_enter_openat /strcontains(str(args.filename), ".conf")/ {
    printf("%s opens %s\n", str_concat(comm, ":"), str(args.filename));
}
```

A string is at most 256 bytes, so `str_concat()` refuses two that could be
longer together: `str()` counts 64 bytes unless told otherwise, and a literal
its length and a NUL. In a loop, `$s = str_concat($s, ...)` needs constant
bounds and at most 100 passes. A search compares every place the string to
find could start, each time the probe fires. The lengths of its two strings
multiplied can be at most 16,384, as in 64 bytes looked for in 256.

`memcmp(a, b, n)` compares `n` bytes of memory, a constant from 1 to 256.
Like `strncmp()` it is 0 if they match and 1 if not. Unlike it, it goes on past
a NUL. `a` and `b` are pointers, read by the same rule as `str()`, arrays,
structs, `buf()` or strings. Memory that can't be read counts as zeros.

```
tracepoint:syscalls:sys_enter_write /memcmp(args.buf, "GET ", 4) == 0/ { @gets[comm] = count(); }
```

### `path()`

`path(p)` is the full path of a kernel `struct path`, or of what a pointer to
one points to, in `fentry` and `fexit` probes on Linux 5.10 and later, and
[iterators](#iterators) from 5.12:

```
fentry:security_file_open { @opens[comm, path(args.file->f_path, 96)] = count(); }
```

`p` has to come straight from the probe's arguments, as `args.path` or
`args.file->f_path` do. A path that takes more than 128 bytes with its NUL
gives an empty string, not part of the path. `path(p, n)` sets another limit,
at most 256. A map's whole key can take 128 bytes.

For `fentry` and `fexit`, the kernel allows this in only a few functions:
`filp_close`, `dentry_open`, `vfs_getattr`, `vfs_truncate`, `vfs_fallocate`
and, on most kernels, `security_file_open`, `security_file_permission` and
`security_inode_getattr`. In any other function, the run stops before it
starts, and says why. `check` can't tell, because it doesn't load anything.

### `socket_cookie()`

`socket_cookie(sk)` is a socket's cookie: a number the kernel gives it, which
no other socket gets until the host restarts. Unlike the address in `sk`, which
a later socket can have again, it tells connections apart for as long as you
trace. `ss -e` shows it as `sk:`, in hexadecimal.

```
fentry:tcp_sendmsg { @bytes[socket_cookie(args.sk)] = sum(args.size); }
fexit:inet_csk_accept { @accepted[socket_cookie(retval)] = count(); }
```

It works in `fentry` and `fexit` probes on Linux 5.12 and later. It isn't only
a read: the kernel gives a socket a cookie the first time something asks for
it, so `check` and `run` warn when a script uses it (`socket-cookie`).

Because the kernel may write to the socket, scry only passes it one the traced
function is using: an argument such as `args.sk`, or `args.sock->sk` of a
`struct socket`, in `fentry`, and `retval` in `fexit`. An `fexit` probe can't
use the arguments, since the function may have freed the socket: take the cookie
in `fentry` and keep it with `self->cookie = socket_cookie(args.sk)`. A null
pointer, or an error returned as a pointer, gives 0.

`args.sk->__sk_common.skc_cookie.counter` reads the cookie without making one,
in any kernel probe and on any kernel. It is 0 until something has asked for it.

### Values shown as text

Some values are integers in the kernel, but scry shows them as text. It does
this on the traced host, with that host's user names, clock and time zone.
These values can only be map keys or `printf` `%s` arguments. They can't be
used in arithmetic or comparisons, or assigned to variables.

| Value | Shows |
|---|---|
| `username` | The user's name, or the ID if it has none |
| `syscall(id)` | Native syscall name on the traced host, or the number if unknown. Compat processes can use different numbers. |
| `usym(ptr)` | User function, offset and file in the process that hit the probe. Uses the same symbols as user stacks and falls back to the address. |
| `ksym(addr)` | Kernel symbol, such as a function pointer's target: `vfs_read`, or `vfs_read+0x10` for an address inside it, with `[module]` after a module's. Falls back to the address |
| `ntop(x)` | An IP address, from the form in which the kernel stores it, which is in network byte order. `x` can be an IPv4 integer such as `sk->__sk_common.skc_daddr`, shown as `10.1.2.3`. It can also be an array or struct of 4 or 16 bytes, such as a tracepoint's `args.daddr_v6` or `sk->__sk_common.skc_v6_daddr`, shown as `10.1.2.3` or `2001:db8::1` |
| `cgroup_path(id)` | The path of a cgroup v2 ID, such as `cgroup`: `/system.slice/ssh.service`, from the hierarchy's root. Found when the value is shown, so a cgroup removed before then shows as its ID |
| `macaddr(x)` | A MAC address, such as `52:54:00:12:34:56`, from the first 6 bytes of an array, such as `args.dev->perm_addr`, or behind a pointer, such as `args.dev->dev_addr` |
| `strerror(n)` | What an error number means, such as `No such file or directory`. Takes the number or its negative, as system calls and kernel functions return it, and the kernel's own such as `ERESTARTSYS`. Others show as the number |
| `signal_name(n)` | The signal's name, such as `SIGKILL`, or the number if it has none |
| `strftime(format, t)` | A time from `nsecs`, formatted with `%Y %y %m %d %e %H %M %S %j %a %A %b %B %p %z %Z %F %T %D %R %s %%`, and `%f` for microseconds. Only in `printf`: as a map key it would make an entry per event |

```
kprobe:tcp_connect {
    printf("%s %s connects to %s\n", strftime("%T.%f", nsecs), username,
           ntop(args.sk->__sk_common.skc_daddr));
}
```

### User structures

`user_field(args.rqtp, "__kernel_timespec", "tv_nsec")` reads an integer
or enum field from a syscall or user probe pointer. The two literal names
select a struct layout and member from target BTF. Use a layout that matches
the process ABI. Reads use user memory only and return zero on a fault.
Bitfields, pointers and composite members are unsupported.

### Raw bytes

`buf(ptr, n)` reads `n` bytes (at most 64) through a pointer, from user or
kernel memory by the same rule as `str()`. Add a byte offset to a pointer
as in `buf(args.skb->data + args.offset, 8)`. `buf(x)` copies an array or
struct whole, such as a tracepoint's `u8` array or a kernel struct member,
and `buf(x, n)` its first `n` bytes. Unlike a string, nothing is cut at a
NUL. A buffer can be a map key or a `printf` `%r` argument, which shows
printable ASCII as it is and other bytes as `\xNN`. `%rx` shows every byte
as `\xNN`, and `%rh` as two hex digits with spaces between, as in
`de ad be ef`. So `%r` can't be followed directly by a literal `x` or `h`.
A precision limits the bytes shown, as in `%.4rh`. In `--json` output a
buffer is `{"hex": "..."}`.

`buf(ptr, length, max)` reads a runtime length up to a literal maximum
of 1 to 64 bytes. Zero and negative lengths give an empty buffer.
The same form works for arrays and structs if the maximum fits.
Only the actual prefix is printed. As a map key its length distinguishes
a short prefix from a longer one ending in NUL bytes.

```
tracepoint:syscalls:sys_enter_write /args.count >= 8/ {
    printf("%s writes %r\n", comm, buf(args.buf, 8));
}
```

### Tuples

`(a, b, ...)` keeps up to 8 integers and strings together, and `t.0`,
`t.1` and so on take its elements back out, counting from 0. A tuple can be
assigned to a scratch variable or a map, and shown with `printf`'s `%s` as
`(1, bash)`. In `--json` output it is an array. A tuple can't be compared,
be a map key or hold another tuple.

```
tracepoint:syscalls:sys_enter_openat {
    @last[tid] = (nsecs, str(args.filename));
}

tracepoint:syscalls:sys_exit_openat /has_key(@last[tid])/ {
    $open = @last[tid];
    printf("%s took %d ns: %s\n", comm, nsecs - $open.0, $open);
    delete(@last[tid]);
}
```

A variable or map that is assigned tuples in several places keeps them all
in one shape: the same number of elements, each an integer or a string
wherever it is assigned. As with plain values, an integer element is signed
if any assignment makes it signed, and a string element is as long as the
longest. A tuple read from a map where there is none is all zeros and
empty strings.

### Integer casts

`(u8)x`, `(u16)x`, `(u32)x` and `(u64)x` keep the low bits of `x` as an
unsigned value; `(s8)x` to `(s64)x` keep them as a signed one, extending the
sign. `uint8` to `uint64` and `int8` to `int64` are other names for the same.
A cast binds like `-x`, so `(u32)x + 1` casts only `x`.

### Bytes, sizes, offsets and addresses

| Function | Value |
|---|---|
| `bswap(x)` | `x` with its bytes in reverse order. The number of bytes is the width of a cast, as in `bswap((u16)x)`, of a tracepoint field or of a kernel struct member. For anything else it is 8 |
| `sizeof(struct NAME)`, `sizeof(u32)`, `sizeof(x)` | The bytes a type takes, from the kernel's types for a struct or a kernel value such as `curtask->comm`. A constant |
| `offsetof(struct NAME, member)` | A member's byte offset in the struct; `a.b` names one inside another. A constant |
| `container_of(p, struct NAME, member)` | The struct that `p`, a pointer to its `member`, is in: `(struct NAME *)((u64)p - offsetof(struct NAME, member))` |
| `is_err(p)` | 1 if `p` is an error number the kernel returns as a pointer, as its `IS_ERR()` says, else 0 |
| `kaddr("NAME")` | The address of a kernel function or variable, from `/proc/kallsyms`, as in `((struct task_struct *)kaddr("init_task"))->comm`. A constant. Needs root, and a name only one symbol has. Per-CPU variables are refused |
| `cgroupid("/PATH")` | The ID of a cgroup v2 directory, to compare with `cgroup`, as in `/cgroup == cgroupid("/system.slice/ssh.service")/`. The path starts at the root of the hierarchy, or can be the full path starting with `/sys/fs/cgroup`. This is a constant. It matches the cgroup itself, not those below it |
| `uaddr("NAME")` | The address of a function or variable in the file that the block's probe is in, as in `args.arg0 == uaddr("handler")` or `str(uaddr("version"))`. This is a constant, for `uprobe`, `uretprobe` and `usdt` blocks. Libraries and position-independent programs, which most are, are loaded at a different address in each process. For those, use `-p` to limit the run to a process that is already running. Refused if several symbols have the name |
| `reg("NAME")` | The value of a 64-bit register when the probe fired, in `kprobe`, `kretprobe`, `uprobe`, `uretprobe` and `usdt` blocks. The names are `rax` to `r15`, `rip` and `rflags` on x86_64, and `x0` to `x30`, `sp`, `pc` and `pstate` on aarch64. Prefer `args` and `retval`, which work on both |
| `pton("10.1.2.3")` | An IPv4 address as the kernel keeps it, to compare with one such as `sk->__sk_common.skc_daddr`. IPv6 isn't supported yet |

### Operators

From tightest to loosest:

| Operators | |
|---|---|
| `-x`, `!x`, `~x`, `(u32)x` | Negation, logical not, bitwise not, casts |
| `*`, `/`, `%` | As in eBPF, `x / 0` is 0 and `x % 0` is `x` |
| `+`, `-` | |
| `<<`, `>>` | `>>` is arithmetic when the left side is signed |
| `<`, `<=`, `>`, `>=` | |
| `==`, `!=` | Also for strings |
| `&` | |
| `^` | |
| `\|` | |
| `&&` | The right side is skipped when the left is 0 |
| `\|\|` | The right side is skipped when the left is non-zero |
| `c ? a : b` | `a` if `c` is non-zero, else `b`: both integers or both strings |

An operation is signed if either side is signed.

## Script arguments

Arguments after the script's file, or all of them after `-e SCRIPT`, are
`$1`, `$2` and on:

```
scry run -e 'tracepoint:syscalls:sys_enter_openat /pid == $1/ { @[str(args.filename)] = count(); }' 1234
scry run opens-by.scry nginx
```

`$1` is the argument as an integer (decimal, or hex after `0x`, with an
optional `-`), and `str($1)` is the argument as a string. `$#` is the number
of arguments. A script that uses an argument that wasn't given is refused
rather than reading it as 0 or empty. Arguments are part of the plan that
`check` hashes, so `--approved` refuses a run with different arguments.
With a script piped on stdin, give `-` as the file: `scry run - 1234`.

An argument can be part of a probe's name, as in `uprobe:$1:malloc` or
`tracepoint:syscalls:$1`, and can even be a whole probe. It can hold only
what a probe name can: letters, digits, `_`, `/`, `.`, `:`, `+`, `-`, `*`
and `?`. `check` shows the probe with the argument in place.

### Named options

`getopt("NAME", DEFAULT)` is the value of `--NAME=VALUE`, or `DEFAULT` if it
isn't given. Options go after `--`, with any other arguments:

```
tracepoint:syscalls:sys_enter_openat /comm == getopt("comm", "bash") && pid > getopt("min-pid", 0)/ {
    if (getopt("verbose")) { printf("%d %s\n", pid, str(args.filename)); }
    @[str(args.filename)] = count();
}
```

```
scry run opens.scry -- --comm=nginx --verbose
```

- `DEFAULT` is a constant integer or a string literal, and the value must be the
  same kind of thing. For an integer, `true` is 1 and `false` is 0.
- `getopt("NAME")` is 1 if `--NAME` is given, else 0. `--NAME=false` is 0 too.
- The value is a constant, so it can go where one is needed, such as
  `lhist()`'s bounds.
- An option the script doesn't read is an error, and so is one given twice:
  a mistyped filter shouldn't trace more than was asked for.
- Every argument that starts with `--` is an option, so `$1` and `$#` leave
  them out. Like other arguments, options are part of the plan hash.

## Scratch variables

`$name = expression` sets a variable for the rest of the block's run. It
starts unset each time the block runs. `+=`, `-=`, `*=`, `/=`, `%=`, `<<=`,
`>>=`, `&=`, `|=` and `^=` work too. A variable keeps one type, so it can't
switch between integer, string and tuple.

```
tracepoint:sched:sched_switch {
    $preempted = args.prev_state == 0;
    @switches[args.prev_comm, $preempted] = count();
}
```

## Maps

`@name[key, ...]` names an entry, `@name` a map with no key, and `@` the
anonymous map. A map holds either aggregates or assigned values.

Aggregates are kept in the kernel, per CPU, and merged when the map is
read. Probes can't read them back.

| Aggregate | Keeps |
|---|---|
| `count()` | How many times the line ran |
| `sum(x)` | The total of `x` |
| `min(x)`, `max(x)` | The smallest or largest `x` |
| `avg(x)` | The average of `x` |
| `stats(x)` | How many values, their average and their total |
| `hist(x)` | A power-of-two histogram of `x` |
| `lhist(x, min, max, step)` | A histogram of `x` in buckets `step` wide from `min` to `max`, plus one below and one above. The bounds must be constants, with at most 1000 buckets between them |
| `llhist(x, factor, low, high, steps)` | A log-linear histogram, like DTrace's `llquantize`. Each power of `factor` from `factor^low` up to `factor^(high+1)` is split into buckets that are `factor^(m+1)/steps` wide, and there is one more bucket below and one above. For example, `llhist(us, 10, 0, 5, 10)` counts 1 to 9 one at a time, 10 to 90 in tens, and so on up to a million, so it shows both fast and slow operations in detail. `steps` must divide `factor^(low+1)`, and the buckets below each power are left out. There can be at most 1000 buckets, and the parameters after `x` must be constants |
| `tseries(x, interval, n)` | One value of `x` for each `interval`, such as `100ms`, for the last `n` of them: see [Time series](#time-series) |

Each map keeps one aggregate, and the same key types, wherever it is used.
Maps hold 4096 keys unless `--map-entries` says otherwise; a full map counts
the updates it refused and prints the count with its results.

Every map with entries is printed when the run ends, largest values last.

### Time series

`tseries(x, interval, n)` shows how a value changes over time:

```
tracepoint:block:block_rq_issue { @bytes = tseries(args.bytes, 1s, 60, "sum"); }
```

```
@bytes:
14:03:07.512       45056 |@@@@@@@@@@@@@@@@@@@@@@@                 |
14:03:08.512       81920 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
...                    3
14:03:12.512        4096 |@@                                      |
```

- Each interval keeps its last value, or with a fourth argument the `"sum"`,
  `"min"` or `"max"` of its values. `tseries(1, 1s, 60, "sum")` counts events
  per second. There is no average: keep a sum and a count, in two maps.
- Each key keeps the `n` intervals up to its latest value, and older ones make
  way for new ones. `n` is at most 1000 and `interval` at least `1ms`; both are
  constants.
- `...` says how many intervals had no value. Times are the traced host's local
  time when each interval starts, and `--json` adds `start_ns`, nanoseconds
  since the Unix epoch. Bars below zero are drawn with `-`.
- Like a histogram, a series takes an entry for each interval of each key, out
  of `--map-entries`.

### Declaring a map's size

`let @name = KIND(N);` outside any block gives one map room for `N` entries,
whatever `--map-entries` says:

```
let @start = lruhash(1000);
let @calls = percpuhash(50000);

kprobe:vfs_read { @start[tid] = nsecs; @calls[comm, pid] = count(); }
```

| Kind | For | When it is full |
|---|---|---|
| `hash(N)` | Assigned values | Refuses new keys, and counts them |
| `lruhash(N)` | Assigned values | Evicts the keys used least recently |
| `percpuhash(N)` | Aggregates | Refuses new keys, and counts them |
| `percpulruhash(N)` | Aggregates | Evicts the keys used least recently |

- The size still counts against `--max-map-memory`, and `check` shows it. A
  histogram takes an entry for each bucket of each key.
- The kernel doesn't say when it evicts, and does so in batches, often
  before the map is full. scry counts the keys added, so a map that lost
  any says it "may have evicted entries" with its results
  (`"may_have_evicted": true` in JSON). An aggregate whose key was evicted
  and came back starts again from nothing.
- A map with no key can't be declared, nor can `self->` variables or pairs,
  which `--map-entries` sizes. A map with a stack in its key can't evict.
- A declaration can come before or after the blocks that use the map. One
  for a map that isn't used only warns.

### Going through a map

`for ($key, $value) in @name { ... }` runs its body once for each entry. A
key of several parts gets a variable for each part, before the one for the
value:

```
kprobe:vfs_read { @calls[comm, pid] = count(); }

interval:s:10 {
    for ($comm, $pid, $n) in @calls {
        if ($n > 1000) { printf("%s (%d) read %d times\n", $comm, $pid, $n); }
    }
    clear(@calls);
}
```

The variables can't be set, and hold only inside the loop. `break`,
`continue` and `return` work as in other loops, and the loop can't be
inside another that runs as a loop.

- In `BEGIN`, `END` and `interval` blocks, the map is read once when the loop
  starts, and merged across CPUs. The loop goes through every entry, however
  many there are, from the smallest value to the largest, as `print()` shows
  them. The values must be one number, a string or a tuple, so this doesn't
  work for `hist()`, `lhist()` or `tseries()`. For `stats()`, the numbers in
  the variable are [`$s.count`, `$s.avg` and `$s.total`](#looking-in-maps).
  Values are as they were recorded, without `normalize()`.
- In probes, this needs Linux 5.13, and only works for
  [assigned values](#assigned-values), since each CPU keeps its own part of
  an aggregate. Entries come in no particular order, and other CPUs can
  change the map meanwhile. The body can't assign to the map, and can only
  delete the entry it is at, as in `delete(@start[$tid])`. The map may have
  room for at most 10,000 entries, counting its size and not what is in it:
  declare a smaller one if `--map-entries` is more.

A loop in a probe goes through the whole map each time the probe fires, so
keep it to probes that fire rarely, or use an `interval` block.

### Assigned values

Any other value assigned to a map is kept as it is, shared by all CPUs, so
a later probe can read it back. `@name[key]` in an expression is the value
last assigned for the key, or 0 if there is none. This is how a script
measures the time between two probes:

```
tracepoint:syscalls:sys_enter_read { @start[tid] = nsecs; }

tracepoint:syscalls:sys_exit_read /@start[tid] != 0/ {
    @us[comm] = hist((nsecs - @start[tid]) / 1000);
    delete(@start[tid]);
}
```

Delete entries once they are used. Otherwise the map fills up with threads
that never came back.

A map holds integers, strings or [tuples](#tuples), as in
`@file[tid] = str(args.filename)`. If a string is read from an entry that
isn't there, it is empty. A map of strings has room for the longest string
that is assigned to it. A map of strings or tuples can't be zeroed, truncated
or normalized.

Reading and assigning are separate steps, so `@n[k] = @n[k] + 1` on two CPUs
at once can lose an update. `count()` never does. A key can read another map,
as in `@bytes[@fd[tid]]`, up to 4 reads deep. `BEGIN`, `END` and `interval`
blocks can read maps but not assign them.

### Thread variables

`self->name` is a variable that each thread has its own copy of, and that is
kept from one probe to the next. It is another name for the map `@name[tid]`,
written without the `@`. It holds an integer or a string, and is 0 or an empty
string if the thread hasn't set it. `delete()` and `has_key()` work on it.
Unlike maps, thread variables aren't printed with the results.

```
kprobe:vfs_read { self->start = nsecs; }
kretprobe:vfs_read /self->start/ {
    @us[comm] = hist((nsecs - self->start) / 1000);
    delete(self->start);
}
```

Delete a thread variable once it has been used: a thread that never comes
back leaves its value in the map, and a full map refuses new ones, which
scry counts and reports.

### Looking in maps

`has_key(@map[key])` is 1 if the map has the key, else 0, in a probe:

```
kretprobe:vfs_read /has_key(@start[tid])/ { ... }
```

`has_key(@map, key)` is another way to write it, and `delete(@map, key)`
is `delete(@map[key])`. A key of several parts is written the same way:
`has_key(@m, pid, comm)`.

`len(@map)` is how many keys a map has, in a `BEGIN`, `END` or `interval`
block:

```
interval:s:5 { printf("%d threads seen\n", len(@seen)); }
```

`BEGIN`, `END` and `interval` blocks can also read maps and use `has_key()`.
Unlike probes, they can read aggregates. They get the same number as is
printed: the total of `count()` and `sum()` over every CPU, the smallest of
`min()`, the largest of `max()` and the mean of `avg()`. The numbers of a
`stats()` map are read one at a time, as `@s[key].count`, `@s[key].avg` and
`@s[key].total`.

A key that isn't there reads as 0. In these blocks, keys can only have
integers and strings. Each statement reads the map as it is when the statement
runs, and `normalize()` doesn't change what is read. Probes can only read
assigned values, because each CPU keeps its own part of an aggregate.

```
END {
    printf("%d of %d reads were slow\n", @slow, @reads);
    printf("sh: %d\n", @calls["sh"]);
}
```

## Pairs

A pair is the time between two probes, matched by a key. It replaces the
start-time map of the pattern above:

```
pair read[tid] = tracepoint:syscalls:sys_enter_read -> tracepoint:syscalls:sys_exit_read

read:end {
    @us[comm] = hist(read.ns / 1000);
}
```

`pair NAME[KEY] = START -> END` declares it. The key is evaluated at each
probe on its own, in that probe's context, and an end is matched with the
start that had the same key. Work that moves between threads needs a key
other than `tid`. When the two probes need different expressions, each gets
its own key instead:

```
pair req = kprobe:start_request[args.req] -> kprobe:finish_request[args.rq]
```

`NAME:end` blocks run each time the pair ends, with `NAME.ns`, the
nanoseconds since its start. A pair can have any number of them, each with
its own predicate. Other builtins, `args` and `retval` are the end probe's.

`with { NAME = expr, ... }` keeps values from the start, which the end
blocks read as `PAIR.NAME`:

```
pair read[tid] = tracepoint:syscalls:sys_enter_read with { fd = args.fd }
    -> tracepoint:syscalls:sys_exit_read

read:end /read.ns > 100000000/ {
    printf("%s: fd %d took %d ms\n", comm, read.fd, read.ns / 1000000);
}
```

A predicate after the start probe decides which starts are recorded, which
keeps the map small:

```
pair read[tid] = kprobe:vfs_read /comm == "postgres"/ -> kretprobe:vfs_read
```

The end probe can't have one, because an end that didn't match would leave
its start open. Filter in a `NAME:end` block instead.

A kept kernel pointer keeps its type, so a handler can follow it:

```
pair read[tid] = kprobe:vfs_read with { file = args.file } -> kretprobe:vfs_read

read:end {
    @us[str(read.file->f_path.dentry->d_name.name)] = hist(read.ns / 1000);
}
```

A pair can keep up to 8 values, which can be integers, pointers, strings and
stacks. For example, `with { stack = kstack }` lets the end use the stack from
the start as a map key. A kept `ustack` includes the ID of the process that
started the pair. A script can have up to 16 pairs. A pair can't start and end
at the same probe, because the kernel doesn't order two programs on one probe.

With wildcards on both sides, add `func` to the key, so each function's
start is matched with its own return rather than whichever returns first
on that thread. scry warns when it is missing:

```
pair vfs[tid, func] = kprobe:vfs_* -> kretprobe:vfs_*
vfs:end { @us[probe] = hist(vfs.ns / 1000); }
```

`pair nested NAME[KEY] = ...` keeps up to 8 starts per key, and each end
matches the latest, so recursive calls are timed correctly:

```
pair nested walk[tid] = kprobe:walk_component -> kretprobe:walk_component
```

Starts past the 8th are counted and not kept, and their ends then match
an outer start. Nesting is for keys that include `tid`: a thread's calls
end in the reverse order they start, while other keys can interleave.

Any probe can look at a start that hasn't ended: `NAME[KEY].ns` is the
time since it, `NAME[KEY].NAME` a value it kept, and `has_key(NAME[KEY])`
whether there is one. Without one they read 0 or an empty string. A nested
pair's latest start is the one read. This tells you which operation a thread
is inside:

```
pair read[tid] = tracepoint:syscalls:sys_enter_read with { fd = args.fd }
    -> tracepoint:syscalls:sys_exit_read

kprobe:submit_bio /has_key(read[tid])/ { @bios_by_fd[read[tid].fd] = count(); }
```

The key must have the pair's types, and a kept pointer reads as a plain
number. Declare the pair above the probes that read it.

`print(open(NAME))` in a `BEGIN`, `END` or `interval` block lists the
starts with no end yet, by key, with how long ago each started: the place
to look when something seems stuck.

```
interval:s:5 { print(open(read)); }
```

After the list it prints what the pair couldn't match so far, if
anything. `check` lists each pair with its key, probes, kept values and
handlers.

Nothing is lost silently. When the run stops, scry prints, for each
pair, the starts still open, the ends with no start, the starts that came
again before their end, and the starts the full map couldn't keep:

- An end with no start is counted. Expect some when a run begins: calls
  already in progress end without a start scry saw. Two ends for one
  start, on different CPUs, time it once, and the other counts as
  unmatched.
- A key that starts again before it ends replaces the earlier start, and
  is counted. Recursion therefore times the innermost call's end against
  the latest start, which is wrong; use a nested pair for that.
- Open starts are kept until they end, however old: the oldest may be the
  hung operations you are looking for. A full map refuses new starts and
  counts them; `--map-entries` makes it larger.
- Some keys aren't unique. Matching block requests by
  `(args.dev, args.sector)` usually works, but flush requests have no
  meaningful sector, and a request that is completed in parts ends more than
  once.

## Actions

| Action | Does |
|---|---|
| `printf(format, args...)` | Prints a line. C-style formats: `%d %i %u %x %X %o %p %s %c %%`, and `%r`, `%rx` or `%rh` for `buf()`. `%s` also shows a kernel enum by name. Flags, widths and precision work as in C. Up to 16 arguments |
| `errorf(format, args...)`, `warnf(format, args...)` | Like `printf()`, but prints an error or a warning on stderr, with its place in the script: `slow.scry:3: error: ...`. The run continues, and its exit status stays the same. In `--json` output their type is `errorf` or `warnf`, because scry uses `error` and `warning` for its own messages |
| `print(@map)` | Prints a map now |
| `print(value)` | Prints one value and a newline, as `printf` would with `%d` or `%u` for an integer, `%s` for a string, a tuple or text such as `username`, and `%r` for a buffer. `print(@map)` with no key prints the whole map |
| `printa(format, @map)` | Prints a line for each entry with a `printf` format, as in `printa("%-16s %@8d\n", @calls)`. The parts of the key are used for the conversions in order. The value is used for the conversion with `@`, or for the last one if none has it. Entries are in the same order as for `print()`, with the largest last. This is for maps with one number per entry: `count()`, `sum()`, `min()`, `max()`, `avg()` and assigned values. It counts as one event |
| `print(@map, N)` | Prints only the map's `N` largest entries. `N` must be a constant |
| `clear(@map)` | Empties a map |
| `zero(@map)` | Sets every value to zero and keeps the keys, so a quiet key still shows. Entries of `avg()`, `stats()`, `min()`, `max()` and histograms then hold nothing, so they aren't shown until they are updated again |
| `normalize(@map, N)` | From now on, shows the values of the map divided by `N` and rounded toward zero, as in `normalize(@bytes, 1024)` for KiB. In an `interval:s:5` block, `normalize(@calls, 5)` gives a count per second. The output says what it divided by. Doesn't work for histograms. For `avg()` and `stats()`, the number of values isn't divided |
| `trunc(@map, N)` | Keeps the map's `N` largest entries, the ones `print(@map, N)` shows, and removes the rest. `trunc(@map)` empties it like `clear()` |
| `delete(@map[key])` | Removes one entry, in kernel probes. `delete(@map)` empties a map without a key. For a histogram or series, it removes every bucket of the entry, which costs more: 66 deletes for `hist()`, and one per bucket for `lhist()`, `llhist()` and `tseries()` |
| `exit()` | Stops the run, as Ctrl-C would |

`printf` events are sent from the kernel through a ring buffer and formatted
by scry. If the buffer fills, events are lost and the count is printed. A
run stops after `--max-events` (10,000) events, and each `print()` counts as
one.

In a kernel probe, `print()`, `printa()`, `clear()`, `zero()`, `trunc()` and
`normalize()` are sent through the same ring buffer. scry does them when it
reads the buffer, about every 100ms. A `print()` can therefore show updates
that were made just after it, and a `clear()` empties what the map holds by
then. Each print reads the whole map, so printing from a busy probe is slow.
Prefer an `interval` block.

## Limits

Every run is bounded. The limits are shown by `check`, and can be raised:

| Flag | Default |
|---|---|
| `--duration` | None: the run lasts until Ctrl-C, `exit()` or another limit |
| `--max-events` | 10,000 `printf`, `errorf`, `warnf` and `print` events |
| `--map-entries` | 4096 keys per map, other than [declared](#declaring-a-maps-size) ones |
| `--max-map-memory` | 64M of kernel memory for all maps |
| `--max-probes` | 100 probes |

A script with no kernel probes, no intervals and no time limit stops right
after `BEGIN`.

Scripts themselves have fixed limits, far past what real ones need, so a
script, perhaps written by an agent, can't make scry crash or run out of
memory:

- A script is at most 1 MiB.
- Parentheses, unary operators, casts, `?:` and blocks nest at most 64 deep.
- An expression is at most 128 operations deep, a chain such as `a || b ||
  c` counting one for each operator. Variables can hold parts of a longer
  one.
- Filters add at most 100,000 tokens where they are used, counting the
  filters they use.

## What scry never does

scry only observes. It has no way to change what the system does: it has no
`system()`, sends no signals, and doesn't change return values or memory.
There are two exceptions, and it warns about both. They are the semaphore of a
[guarded USDT probe](#user-programs), and the ID that
[`socket_cookie()`](#socket_cookie) may give to a socket. scry never pins BPF
objects, so everything it loads goes away when it exits.
