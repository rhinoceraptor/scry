# Diagnostic tools

These scry scripts cover the top-level scripts in [bpftrace tools](https://github.com/bpftrace/bpftrace/tree/master/tools).
Each runs independently. Probe names, BTF fields and installed libraries vary by host.

```sh
scry check examples/tools/biosnoop.scry
sudo scry run --duration 10s examples/tools/biosnoop.scry
```

Use a short duration on busy systems. Commands, arguments, paths and socket
contents can contain secrets. For those tools, use `-p PID` to narrow collection.
Avoid PID filters for cross-task events such as I/O completion and wakeups.
Wildcards like `vfs_*` can exceed the default probe limit.

| Tool | What it reports |
|---|---|
| bashreadline | Lines returned by Bash readline |
| biolatency | Issue to completion time by operation |
| biolatency-kp | Block multiqueue latency by request pointer |
| biosnoop | Issuer, device, sector, operation, bytes, error and microseconds |
| biostacks | Completion latency by issuing command and kernel stack |
| bitesize | Issued bytes by operation |
| capable | Capability checks and their return codes |
| cpuwalk | Non-idle samples by CPU |
| dcsnoop | Directory cache hits and misses through d_lookup |
| execsnoop | execve and execveat attempts with parent PID and arguments |
| gethostlatency | libc hostname resolution times |
| killsnoop | kill syscall targets, signals and results |
| loads | 1, 5 and 15 minute load averages every second |
| mdflush | Software RAID flushes by process and disk |
| naptime | Requested sleep or deadline and elapsed time, including interrupted calls |
| oomkill | OOM trigger, selected task and memory context |
| opensnoop | openat and openat2 paths and results |
| pidpersec | Tasks created per second, including threads |
| runqlat | Wakeup or runnable switch-out to dispatch, in microseconds |
| runqlen | Tasks waiting on sampled busy CPUs with fair group scheduling |
| setuids | UID changes requested and syscall results |
| ssllatency | OpenSSL 3 handshake, read, write and public RSA sign/verify timing distributions |
| sslsnoop | The same OpenSSL calls with individual times and results |
| statsnoop | newfstatat and statx paths and results |
| swapin | swap_read_folio calls per process |
| syncsnoop | File and filesystem synchronization calls |
| syscount | Counts by native syscall name |
| tcpaccept | Accepted socket endpoints and process |
| tcpconnect | Active connection attempts entering SYN_SENT |
| tcpdrop | Drops with a TCP socket, grouped by reason and kernel stack |
| tcplife | Established to closed time and byte counters |
| tcpretrans | TCP retransmission endpoints and state |
| tcpsynbl | Accept queue occupancy at SYN processing by backlog limit |
| threadsnoop | pthread_create attempts and start functions on modern glibc |
| undump | UNIX socket receive prefixes up to 16 bytes, limited to the requested linear data |
| vfscount | Calls per matching VFS function |
| vfsstat | Selected VFS call counts each second |
| writeback | Writeback pages, reason number and duration by device |
| xfsdist | XFS read, write, open and fsync latency |
| zfsdist | ZFS (OpenZFS ZPL) read, write, open and fsync latency |

The block tracepoints match device and sector. Flushes, repeated sectors and
partial completions can produce ambiguous matches. Concurrent writebacks on
one device can also overlap. Check the pair counters when interpreting results.

`syscount` assumes the native syscall ABI. `threadsnoop` falls back to
addresses when a process exits before symbolization or lacks symbols.
The [development guide](../../docs/development.md#language-and-editor-changes)
describes the parser and VM checks.
