# Example scripts

See [tools](tools/README.md) for ports of the bpftrace tool collection.

Each `.scry` file is a script for `scry run`. Loading eBPF needs root:

```sh
sudo scry run examples/opens.scry
sudo scry run --duration 10s examples/read-sizes.scry
scry check examples/block-io.scry   # compile only, attaches nothing
```

From this repository, `just vm-example VM NAME DURATION` builds the static
binary and runs an example as root in a Lima VM, for example
`just vm-example ubuntu-26 opens 10s`.

A run stops on Ctrl-C, on `exit()`, or after `--duration` if you give one, and maps
are printed when it stops. Scripts that print each event stop after
`--max-events` (10,000 by default).

| Script | Shows |
|---|---|
| `syscalls-by-process` | System calls by process name |
| `syscalls-per-second` | The same, printed and cleared every second, for ten seconds (`interval`, `print`, `clear`, `exit`) |
| `opens` | Every file opened with `openat`, with the process (`printf`, `str`) |
| `open-calls` | Which open system calls each process uses (a wildcard probe, `probe`) |
| `path-opened` | Who opens `/etc/passwd` (string comparison in a predicate) |
| `failed-opens` | Failed opens by process and errno |
| `execs` | Programs as they start |
| `read-sizes` | Histograms of bytes returned by `read`, by process (`hist`) |
| `write-stats` | Smallest, largest, average and total `write` sizes (`min`, `max`, `avg`, `sum`) |
| `context-switches` | Who gets switched off the CPU, and whether it was preempted (scratch variables) |
| `process-lifecycle` | Forks and exits |
| `signals` | Signals sent, by whom and to whom |
| `block-io` | Disk request sizes by process, and request kinds |
| `tcp-states` | TCP state changes, and new outgoing connections |
| `open-processes` | Opens per process, forgetting processes as they exit (`delete`) |
| `variables` | Read sizes in KiB, and how far reads fall short of what they asked for (scratch and thread variables, `/=`) |
| `files-read` | Bytes read, by process and file name (`fexit`, struct members) |
| `tcp-sends` | TCP send sizes, and failed sends by error (`kprobe`, `kretprobe`) |
| `vfs-calls` | Calls to each `vfs_*` kernel function (a kprobe wildcard) |
| `bash-commands` | Commands typed into bash (`uretprobe`, `str(retval)`) |
| `malloc-sizes` | Sizes asked of `malloc`, by process (`uprobe` in a library) |
| `read-pairs` | The same with a pair, plus slow reads and reads still waiting (`pair`, `open()`) |
| `block-latency` | How long block I/O takes, matched by device and sector (a pair keyed on two values) |
| `read-latency` | How long `read()` takes, per program (a start time kept in a map) |
| `cpu-stacks` | What runs on the CPUs, with kernel and user stacks (`profile`, `kstack`, `ustack`) |

A few things to know:

- scry leaves itself out of what it traces, and over SSH the session that
  started it too, so tracing a busy probe doesn't mostly show scry's own
  output. It says which processes it left out; `--include-self` traces them.
- A wildcard such as `tracepoint:syscalls:sys_enter_open*` attaches to every
  match (`scry probes` shows what it matches). A script may attach to 100
  probes unless `--max-probes` allows more. Detaching takes the kernel a
  moment per probe, so a run with hundreds of them takes a while to stop.
- `str()` of a user pointer read when a system call starts can come back
  empty if the page hasn't been touched yet. You'll see the odd blank path
  in `opens`.
- Process names, paths and other traced strings are escaped before they are
  printed, so they can't send control characters to your terminal.
