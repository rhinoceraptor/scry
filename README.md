scry
----

An experimental bpftrace- and DTrace-like tracer for Linux.

scry compiles a short awk-like script to eBPF. It can run on the local machine as you
would with DTrace or bpftrace, or over SSH on a remote machine.

Its design constraints are safety but don't use it in production.

![scry timing ZFS reads on a remote host over SSH: it asks for the sudo password, attaches a kprobe and kretprobe pair, and prints a latency histogram after Ctrl-C](docs/demo.png)

## Commands

### `scry run`
Runs a script until Ctrl-C, `exit()`, `--duration` or another limit, then prints its maps 

```bash
# Which processes make the most system calls? (Ctrl-C to stop)
sudo scry run -e 'tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }'

# Trace latency for ZFS read, write, open, fsync on remote system
sudo scry run --host ssh://user@192.168.1.2 -e '
probeset zfs_call_enter = kprobe:zpl_iter_read,
    kprobe:zpl_iter_write,
    kprobe:zpl_open,
    kprobe:zpl_fsync

probeset zfs_call_exit = kretprobe:zpl_iter_read,
    kretprobe:zpl_iter_write,
    kretprobe:zpl_open,
    kretprobe:zpl_fsync

pair fs_call_latency[tid, func] = zfs_call_enter -> zfs_call_exit

fs_call_latency:end {
    @us[func] = hist(fs_call_latency.ns / 1000);
}
'
notice: running on user@192.168.1.2
[scry] sudo password for user@192.168.1.2:
Not tracing scry's own processes: scry (888995), sudo (888867), sshd (888565), sshd (888467). Use --include-self to trace them.
Attached 8 probes.
^C
Stopping the remote run...
@us[zpl_fsync]:
[2K, 4K)                1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|

@us[zpl_iter_write]:
[8, 16)                 6 |@@@@@@@@@@@@@@@                         |
[16, 32)               17 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[32, 64)                7 |@@@@@@@@@@@@@@@@@                       |
[64, 128)               3 |@@@@@@@@                                |
[128, 256)              1 |@@@                                     |

@us[zpl_open]:
[1]                    42 |@@                                      |
[2, 4)               1506 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[4, 8)                 37 |@                                       |
[8, 16)                 1 |@                                       |

@us[zpl_iter_read]:
[2, 4)                525 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[4, 8)                203 |@@@@@@@@@@@@@@@@                        |
[8, 16)               261 |@@@@@@@@@@@@@@@@@@@@                    |
[16, 32)              457 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@     |
[32, 64)              107 |@@@@@@@@@                               |
[64, 128)              31 |@@@                                     |
[128, 256)             10 |@                                       |

pair fs_call_latency: 124 ended without a start (calls already under way when tracing began end this way); 623 started again before ending, replacing the earlier start; 7 were still open when the run stopped
Stopped after 6.6s (Ctrl-C).
```

### `scry check`
Compiles a script against the host's kernel and shows what a run would do: probes, maps, limits, memory and a plan hash 

```bash
sudo scry check -e '
probeset zfs_call_enter = kprobe:zpl_iter_read,
    kprobe:zpl_iter_write,
    kprobe:zpl_open,
    kprobe:zpl_fsync

probeset zfs_call_exit = kretprobe:zpl_iter_read,
    kretprobe:zpl_iter_write,
    kretprobe:zpl_open,
    kretprobe:zpl_fsync

pair fs_call_latency[tid, func] = zfs_call_enter -> zfs_call_exit

fs_call_latency:end {
    @us[func] = hist(fs_call_latency.ns / 1000);
}
'
[sudo] password for user:
script "-e" is valid
probes:
  kprobe:zpl_iter_read
  kprobe:zpl_iter_write
  kprobe:zpl_open
  kprobe:zpl_fsync
  kretprobe:zpl_iter_read
  kretprobe:zpl_iter_write
  kretprobe:zpl_open
  kretprobe:zpl_fsync
maps:
  @us[string[64]] = hist(int)
pairs:
  fs_call_latency[uint, string[64]] = kprobe:zpl_fsync and 3 more -> kretprobe:zpl_fsync and 3 more, 1 handler
limits: no time limit, 100 probes, 10000 printf and print events, 4096 entries per map, 64 MiB of map memory
estimated map memory: 2.1 MiB on 28 CPUs
host: g16 (Linux 6.18.68, x86_64)
plan hash: 889c0e3e72ba15af (run with --approved 889c0e3e72ba15af to refuse any change to this plan)
nothing was loaded or attached
```

### `scry probes [PATTERN] [-v]`
Lists the host's tracepoints and kernel functions, such as `scry probes 'syscalls:*open*' -v` or `scry probes 'fexit:vfs_read' -v`, with their arguments. `'uprobe:bash:*'` lists a program's functions, `'uprobe:/opt/app/lib/lib*.so:*publish*'` those of every matching library, and `'usdt:/path/to/program'` its USDT probes. A wildcard in the kind searches every kind it matches: `'k*probe:vfs_read'` lists kprobes and kretprobes 

```bash
sudo scry probes "k*probe:zpl_open*"
kprobe:zpl_open
kretprobe:zpl_open

sudo scry probes "k*probe:zpl_open*" -v
kprobe:zpl_open
    args.ip: pointer (struct inode *)
    args.filp: pointer (struct file *)
kretprobe:zpl_open
    retval: int (int)
```

### `scry doctor`
Checks whether a host can be traced: kernel, privileges, tracefs, BTF, lockdown, and whether syscall entry probes run on every CPU 

```bash
sudo scry doctor
ok       kernel        6.18.68
ok       architecture  x86_64
ok       privileges    running as root
ok       tracefs       /sys/kernel/tracing/events
ok       btf           /sys/kernel/btf/vmlinux
ok       fentry        fentry and fexit probes are available
ok       lockdown      none
ok       memlock       not used for BPF memory since 5.11
ok       bpf           created and closed a test map and ring buffer
ok       syscall-entry a test probe on syscall entry tracepoints ran on all 28 CPUs
Ready to trace.
```

### `scry flamegraph`
Samples every CPU's stacks 99 times a second until Ctrl-C or `--duration`, then draws them as a flame graph: each box is a function, as wide as its share of the samples, with its callers below it. Hover over a box to see its count, and click one to zoom in. `--folded` writes folded stacks for other tools instead, as `scry run --folded` does for any map of stacks.

```bash
sudo scry flamegraph --duration 30s            # writes flamegraph.svg
sudo scry flamegraph -p 4121 -o api.svg        # one process
scry flamegraph --host ssh://web1 --folded > web1.folded
```

`-p` and `-c` sample only that process, not the processes it starts, so profile a shell command with `-c 'exec make'` rather than `-c 'make'`. User stacks need frame pointers. Without them, or once a short-lived process has exited, frames show as their file or `[unknown]`. `--build-ids` names the frames of processes that exit within a second.

## Requirements

- Linux 5.8 or later on x86_64 or aarch64, with BTF
  (`/sys/kernel/btf/vmlinux`) to read kernel functions' arguments. `fentry`
  and `fexit` probes need 6.0 or later on aarch64.
- Root, or `CAP_BPF` and `CAP_PERFMON`, on the traced host. Over SSH: a root
  login, or `sudo` (scry asks for its password on your terminal if it
  wants one).
- For remote runs, a build of scry for the host's architecture. A copy of scry
  itself will do if it is the same as yours. For the other,
  see [other architectures](docs/remote.md#hosts-of-another-architecture).

Repeat `--host` to trace [several hosts at once](docs/remote.md#several-hosts),
with each line of output marked with its host.

## Safety

- Observe only, scry can't change what the system does
  - no signals, no changed return values, no writes to memory, no running commands.
  - There are two exceptions, and scry warns about both. For a USDT probe guarded
    by a semaphore, the kernel raises the semaphore while the probe is attached.
    For `socket_cookie()`, the kernel gives a socket an ID if it has none.
- Always bounded, every run has a cap on probes, map memory and printed events
- Leaves nothing behind, scry remote executes via a memfd like a rootkit
- Trace output is untrusted, control characters in traced strings are escaped
- Recordings, each run is logged on your machine: time, user, host, script, limits and outcome, but no trace output.

## Documentation

- [The language](docs/language.md): probes, predicates, maps, pairs and actions
- [Remote mode](docs/remote.md): what happens on a host you trace over SSH, and what it records
- [Examples](examples/): scripts to start from

## Building

`nix develop` gives you a shell with the tools, and `nix build .#static` builds
the static release binary in `result/bin/scry`. There is also a `justfile` for you to use.
`cargo test` runs without root. See the [development guide](docs/development.md)
for test VMs, the [architecture guide](docs/architecture.md) for internals,
and [TODO.md](TODO.md) for open work.

## License

MPL-2.0. Generated eBPF programs declare the license `Dual MPL/GPL`, which
the kernel requires for the tracing helpers they use.
