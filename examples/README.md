# Example scripts

Each `.trace` file is a script for `creeprs run`. Loading eBPF needs root:

```sh
sudo creeprs run examples/opens.trace
sudo creeprs run --duration 10s examples/read-sizes.trace
creeprs check examples/block-io.trace   # compile only, attaches nothing
```

From this repository, `just vm-example VM NAME DURATION` builds the static
binary and runs an example as root in a Lima VM, for example
`just vm-example debian-13 opens 10s`.

A run stops on Ctrl-C, on `exit()`, or after `--duration` if you give one, and maps
are printed when it stops. Scripts that print each event stop after
`--max-events` (10,000 by default).

| Script | Shows |
|---|---|
| `syscalls-by-process` | System calls by process name |
| `syscalls-per-second` | The same, printed and cleared every second, for ten seconds (`interval`, `print`, `clear`, `exit`) |
| `opens` | Every file opened with `openat`, with the process (`printf`, `str`) |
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
| `variables` | Read sizes in KiB, using scratch variables and `/=` |

A few things to know:

- Tracing a busy probe with no predicate, such as `raw_syscalls:sys_enter`,
  also traces creeprs itself and your SSH session.
- `str()` of a user pointer read when a system call starts can come back
  empty if the page hasn't been touched yet. You'll see the odd blank path
  in `opens`.
- Process names, paths and other traced strings are escaped before they are
  printed, so they can't send control characters to your terminal.
