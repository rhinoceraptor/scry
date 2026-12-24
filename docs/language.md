# The creeprs language

A creeprs script is a list of probe blocks. Each block names where to attach,
an optional predicate, and statements to run each time the probe fires:

```
tracepoint:syscalls:sys_enter_openat /pid != 1/ {
    @opens[comm] = count();
}
```

The language is close to bpftrace's, but it is not compatible with it, and
it covers less so far. This page describes what works today. `creeprs check`
compiles a script without running it, and points at anything that isn't
supported yet.

Comments are `// to the end of the line` and `/* blocks */`. A first line
starting with `#!` is ignored, so scripts can be made executable.

## Probes

| Probe | Fires |
|---|---|
| `tracepoint:CATEGORY:NAME` | When the kernel passes that tracepoint. `creeprs probes` lists them |
| `BEGIN` | Once, before the other probes start |
| `END` | Once, after they stop |
| `interval:s:N`, `interval:ms:N` | Every N seconds or milliseconds, from 10ms to 24 hours. Also written `interval:5s` |

A block can name several probes, separated by commas:

```
tracepoint:sched:sched_process_fork, tracepoint:sched:sched_process_exit {
    @[probe] = count();
}
```

A tracepoint can use the wildcards `*` and `?` in its category or name:
`tracepoint:syscalls:sys_enter_open*` attaches to every match. A script may
attach to 100 probes unless `--max-probes` allows more.

`BEGIN`, `END` and `interval` blocks run in creeprs itself rather than in
the kernel, so they can't read anything about a traced event: no `pid`,
`comm` or `args` there.

## Predicates

`/expression/` after the probes runs the block only when the expression is
non-zero:

```
tracepoint:syscalls:sys_enter_openat /str(args.filename) == "/etc/passwd"/ {
    printf("%d %s\n", pid, comm);
}
```

Predicates are the only conditional for now; there is no `if`.

## Values

There are two types: 64-bit integers, signed or unsigned, and strings.

- Integer literals: `42`, `0x2a`. A literal is signed unless it is too large
  for a signed 64-bit integer.
- String literals: `"text"`, with the escapes `\n`, `\t`, `\r`, `\\`
  and `\"`.
- Strings can be compared with `==` and `!=`, and used as map keys and
  `printf` arguments.

### Builtins

| Name | Value |
|---|---|
| `pid` | The process ID (thread group ID) of the task that hit the probe |
| `tid` | Its thread ID |
| `comm` | Its name, up to 15 characters |
| `probe` | The probe that fired, such as `tracepoint:sched:sched_switch`, or `BEGIN` |

`pid` and `tid` are as the kernel's initial PID namespace sees them, which
differs from the IDs inside a container.

### Tracepoint arguments

`args.NAME` reads a tracepoint's field. `creeprs probes -v 'CATEGORY:NAME'`
lists the fields and their types. Integer fields keep their size and
signedness. `char` arrays, such as `args.comm`, are strings.

When a block has several tracepoints, a field must be at the same place with
the same type in all of them.

### `str()`

`str(ptr)` reads a NUL-terminated string from a pointer argument, up to 64
bytes; `str(ptr, n)` reads up to `n` bytes, at most 256. Pointers from
`syscalls:*` tracepoints are read as user memory, and others as kernel
memory. A string read when a system call starts can come back empty if its
page hasn't been touched yet.

### Operators

From tightest to loosest:

| Operators | |
|---|---|
| `-x`, `!x`, `~x` | Negation, logical not, bitwise not |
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

An operation is signed if either side is signed.

## Scratch variables

`$name = expression` sets a variable for the rest of the block's run. It
starts unset each time the block runs. `+=`, `-=`, `*=`, `/=` and `%=` work
too. A variable keeps one type: it can't switch between integer and string.

```
tracepoint:sched:sched_switch {
    $preempted = args.prev_state == 0;
    @switches[args.prev_comm, $preempted] = count();
}
```

## Maps

Maps aggregate in the kernel, per CPU, and are merged when they are read.
`@name[key, ...]` names an entry, `@name` a map with no key, and `@` the
anonymous map. A map can only be assigned an aggregate so far, and its value
can't be read back in an expression.

| Aggregate | Keeps |
|---|---|
| `count()` | How many times the line ran |
| `sum(x)` | The total of `x` |
| `min(x)`, `max(x)` | The smallest or largest `x` |
| `avg(x)` | The average of `x` |
| `hist(x)` | A power-of-two histogram of `x` |

Each map keeps one aggregate, and the same key types, wherever it is used.
Maps hold 4096 keys unless `--map-entries` says otherwise; a full map counts
the updates it refused and prints the count with its results.

Every map with entries is printed when the run ends, largest values last.

## Actions

| Action | Does |
|---|---|
| `printf(format, args...)` | Prints a line. C-style formats: `%d %i %u %x %X %o %s %c %%`, with flags, widths and precision. Up to 16 arguments |
| `print(@map)` | Prints a map now. In `BEGIN`, `END` and `interval` blocks |
| `clear(@map)` | Empties a map. In `BEGIN`, `END` and `interval` blocks |
| `delete(@map[key])` | Removes one entry. In kernel probes, not for histograms yet |
| `exit()` | Stops the run, as Ctrl-C would |

`printf` events are sent from the kernel through a ring buffer and formatted
by creeprs. If the buffer fills, events are lost and the count is printed. A
run stops after `--max-events` (10,000) events.

## Limits

Every run is bounded. The limits are shown by `check`, and can be raised:

| Flag | Default |
|---|---|
| `--duration` | None: the run lasts until Ctrl-C, `exit()` or another limit |
| `--max-events` | 10,000 `printf` and `print` events |
| `--map-entries` | 4096 keys per map |
| `--max-map-memory` | 64M of kernel memory for all maps |
| `--max-probes` | 100 probes |

A script with no kernel probes, no intervals and no time limit stops right
after `BEGIN`.

## What creeprs never does

creeprs only observes. It has no way to change what the system does: no
`system()`, no sending signals, no changing return values or memory. It
never pins BPF objects, so everything it loads goes away when it exits.
