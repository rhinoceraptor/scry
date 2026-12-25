# Remote mode: how creeprs reaches a host

`creeprs run --host web1 ...` traces a host that has nothing installed. This
page describes exactly what happens there, so that you, your security team
and anyone reading the host's logs can tell what creeprs did.

In short: creeprs runs your own `ssh`, sends a copy of itself, and runs that
copy as root. The copy compiles the script against the host's kernel, loads
it, and streams the results back. When the run ends, or the connection is
lost, the copy exits, which detaches everything. Nothing is installed, and no
file is left behind.

## Before you use it

Loading eBPF programs as root is a production action, even though creeprs
only observes. Get the tool approved for use ahead of time, the way you would
any other diagnostic tool, and follow your normal change process. creeprs is
not a way around change control, and it doesn't hide what it does.

## What you need

On your machine: the static `creeprs` binary and `ssh`.

On the host:

- Linux 5.8 or later, on the same architecture as your machine (x86_64 or
  aarch64). creeprs checks this before sending anything.
- An SSH login that is root, or that can run `sudo -n` without a password.
  creeprs never asks for a password, and fails clearly if sudo wants one.
- `/sys/kernel/btf/vmlinux` for kernel function probes. Tracepoints work
  without it.
- Optional: Python 3.8 or later, so the copy can run from memory. Without it,
  creeprs uses a temporary file instead.

`creeprs doctor --host web1` checks all of this and reports anything missing.

## Connecting

creeprs runs the system `ssh`, never an SSH library. Your `~/.ssh/config`,
keys, agent, jump hosts and `ProxyCommand` tunnels (such as GCP IAP or AWS
Session Manager) all work as they do for `ssh` itself.

- `--host NAME` is anything `ssh` accepts: `web1`, `admin@10.0.0.5`, or a
  name from your config.
- `--ssh-command 'CMD'` replaces `ssh` with another command, for wrappers
  such as `gcloud compute ssh web1 --`. creeprs appends its own arguments.

When the command is plain `ssh`, creeprs adds:

| Option | Why |
|---|---|
| `-T` | Never a terminal: one could corrupt the binary data |
| `ConnectTimeout=15` | Fail rather than hang on an unreachable host |
| `ServerAliveInterval=15`, `ServerAliveCountMax=3` | Notice a dead connection within about 45 seconds |
| `ControlMaster`, `ControlPath`, `ControlPersist=10m` | Reuse one connection for the checks, the run, and follow-up runs. Only if your config doesn't set up its own |

creeprs's own master connections keep their sockets in
`$XDG_RUNTIME_DIR/creeprs`, or `/tmp/creeprs-UID`, which must belong to you
and be private. A master closes 10 minutes after its last use.

If your ssh config sets a fixed `ControlPath` with no user in it, a run as
`root@web1` may reuse a connection that is logged in as someone else. Put
`%C` or `%r` in your `ControlPath`, or pass `-o ControlPath=none`.

## The steps on the host

### 1. Preflight

One short `sh` script runs as your SSH user, without sudo. It prints
`key=value` lines: the architecture, kernel release, user ID, whether BTF is
there, whether `sudo -n` works, whether Python 3.8+ is there, the
`vm.memfd_noexec` setting, and the first temporary directory where a file can
be run (it tries `$TMPDIR`, `/tmp`, `/var/tmp` and `/dev/shm`, since some are
mounted `noexec`). To test a directory it creates a `creeprs-check.XXXXXX`
directory there, runs an empty script in it and removes it.

From that, creeprs refuses a host with another architecture, an older
kernel, or no way to become root, and chooses how to start the copy.

### 2. Sending the binary

creeprs starts one more remote command and writes its own binary to it. That
command runs under `sudo -n` unless you logged in as root. The whole
bootstrap runs under sudo, because sudo closes inherited file descriptors.

**From memory**, when Python 3.8+ is there and `vm.memfd_noexec` isn't 2:

1. Python reads exactly the binary's size from stdin into a memfd, an
   anonymous file in memory, named `creeprs`.
2. It runs the memfd with `execve`. The process shows up as `creeprs agent`,
   and `/proc/PID/exe` reads `/memfd:creeprs (deleted)`.

**From a temporary file**, when Python is missing, `vm.memfd_noexec` is 2,
running from memory fails (for example, a security module refuses it), or
you pass `--temp-file`:

1. A private directory `creeprs.XXXXXX` (mode 0700) is made in the temporary
   directory the preflight found, and the binary is copied into it.
2. The binary runs as `creeprs agent --remove PATH`. Its first act is to
   delete that file and its directory, after checking that the file is
   itself.

creeprs prints a notice naming the reason whenever it falls back to a file.
It never changes `vm.memfd_noexec` or any other setting.

The bytes of the binary go over the SSH connection only. Nothing else is
downloaded.

### 3. The agent

The copy, the agent, speaks a small framed protocol over the SSH session's
stdin and stdout: versions are checked, then it receives one request (the
script, its name and the limits) and sends back replies.

- It compiles the script on the host, against that host's own kernel types.
- It loads and attaches the probes through `bpf(2)`. Nothing is pinned, so
  everything it loads goes away when it exits.
- It streams results back. If the connection is too slow, it drops `printf`
  events and counts them, rather than buffering without limit or slowing the
  traced system. The count is printed with the results.
- It leaves itself out of what it traces, along with the processes between
  it and its own SSH session (`sudo`, a shell, the `sshd` session processes).
  Otherwise a busy probe would mostly show creeprs's own output. The run says
  which processes it left out. `--include-self` traces them too.

`check`, `probes` and `doctor` send the agent the same way, but `check` and
`probes` load and attach nothing. `doctor` attaches one probe for a moment,
on `syscalls:sys_enter_openat`, filtered to a thread of its own, to test the
kernel (see "Tracepoint arguments" in `language.md`). creeprs says so when it starts.

## How a run ends

The agent detaches its probes and exits in every one of these cases:

| What happens | What the agent does |
|---|---|
| The time limit, `exit()`, or `--max-events` | Stops, sends the results, exits |
| Ctrl-C on your machine | Your side asks the agent to stop. It sends the results and exits. A second Ctrl-C leaves at once, and the agent stops when its input closes |
| Your `creeprs` or `ssh` is killed, or the connection closes | Its input closes, so it stops at once and exits |
| The connection goes quiet without closing, such as when a laptop sleeps | Your side sends a small ping every 5 seconds. After 30 seconds without hearing anything, the agent stops the run. If it is still stuck sending results 10 seconds later, it exits |
| The agent itself is killed, even with `kill -9` | The kernel detaches everything when the process ends |

Detaching takes the kernel a moment for each probe, so a run with hundreds of
probes takes a while to finish. creeprs says so when this applies.

The remote suite in `tests/integration` checks each of these against test VMs,
and that nothing is left on the host afterwards: no process, no BPF program,
no file.

One small gap: if the agent is killed in the instant between starting from a
temporary file and deleting it, a `creeprs.XXXXXX` directory is left in the
temporary directory.

## What the host records

creeprs doesn't hide. Expect these traces of a run on the host:

- **sshd** logs the login, as for any SSH session.
- **sudo** logs the command it ran: a `python3 -c` or `sh -c` command line
  holding the bootstrap script.
- **The process list** shows `creeprs agent`, owned by root, for the length
  of the run.
- **Security tools** may flag a program run from memory, since malware uses
  the same technique. This is expected. Tell your security team about creeprs
  ahead of time, or use `--temp-file` on hosts where they'd rather see a file.

## What your machine records

Each `run` adds two lines to a local log,
`$XDG_STATE_HOME/creeprs/runs.jsonl` (or `~/.local/state/creeprs/runs.jsonl`):
one when it starts (time, user, host, script, limits) and one when it ends
(the outcome). The log is readable by you only, and never holds trace output.
SSH tunnels may not keep such a record themselves.

## Plans and approval

`creeprs check` compiles the script on the host and shows what a run would
do: its probes, maps, limits, estimated memory, and a plan hash. The hash
covers the script, the limits, the probes and the host.
`creeprs run --approved HASH` with the same arguments refuses to start if any
of them changed since.

The hash catches accidental changes between checking and running. It doesn't
prove that a person approved the run: anyone, an AI agent included, can copy
a hash. If an agent drives creeprs, approval belongs in that agent's own
permission prompt.

## Trace output is untrusted

Process names, paths and other traced strings come from the traced system and
may contain terminal escape codes or text written to mislead whoever reads
it, a person or an AI agent. creeprs escapes control characters in all text
from the host, and in `--json` output keeps traced values in their own
fields.
