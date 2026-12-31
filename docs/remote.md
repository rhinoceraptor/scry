# Remote mode: how scry reaches a host

`scry run --host ssh://user@web1 ...` traces a host that has nothing installed. This
page describes exactly what happens there, so that you, your security team
and anyone reading the host's logs can tell what scry did.

In short: scry runs your own `ssh`, sends a copy of itself, and runs that
copy as root. The copy compiles the script against the host's kernel, loads
it, and streams the results back. When the run ends, or the connection is
lost, the copy exits, which detaches everything. Nothing is installed, and no
file is left behind.

## Before you use it

Loading eBPF programs as root is a production action, even though scry
only observes. Get the tool approved for use ahead of time, the way you would
any other diagnostic tool, and follow your normal change process. scry is
not a way around change control, and it doesn't hide what it does.

## What you need

On your machine: the static `scry` binary and `ssh`.

On the host:

- Linux 5.8 or later on x86_64 or aarch64. scry checks this before sending
  anything. If your machine's architecture is the other one, see
  [below](#hosts-of-another-architecture).
- An SSH login that is root, or that can use `sudo`. If sudo wants a
  password, scry asks for it on your terminal (see "Sudo passwords"
  below). Without a terminal, as when a script or an AI agent runs scry,
  sudo must work without a password.
- `/sys/kernel/btf/vmlinux` for kernel function probes. Tracepoints work
  without it.
- Optional: Python 3.8 or later, so the copy can run from memory. Without it,
  scry uses a temporary file instead.

`scry doctor --host ssh://user@web1` checks all of this and reports anything missing.

## Connecting

scry runs the system `ssh`, never an SSH library. Your `~/.ssh/config`,
keys, agent, jump hosts and `ProxyCommand` tunnels (such as GCP IAP or AWS
Session Manager) all work as they do for `ssh` itself.

- `--host ssh://USER@HOST:PORT` names the host. The user and port are
  optional, and come from your config if left out. `HOST` can be a name from
  your config, or an IPv6 address in brackets. A password is refused, since it
  would show in the process list. Anything else `ssh` accepts, such as `web1`
  or `admin@10.0.0.5`, works too.
- `--ssh-command 'CMD'` replaces `ssh` with another command, for wrappers
  such as `gcloud compute ssh web1 --`. scry appends its own arguments.

When the command is plain `ssh`, scry adds:

| Option | Why |
|---|---|
| `-T` | Never a terminal: one could corrupt the binary data |
| `ConnectTimeout=15` | Fail rather than hang on an unreachable host |
| `ServerAliveInterval=15`, `ServerAliveCountMax=3` | Notice a dead connection within about 45 seconds |
| `ControlMaster`, `ControlPath`, `ControlPersist=10m` | Reuse one connection for the checks, the run, and follow-up runs. Only if your config doesn't set up its own |

scry's own master connections keep their sockets in
`$XDG_RUNTIME_DIR/scry`, or `/tmp/scry-UID`, which must belong to you
and be private. A master closes 10 minutes after its last use.

If your ssh config sets a fixed `ControlPath` with no user in it, a run as
`root@web1` may reuse a connection that is logged in as someone else. Put
`%C` or `%r` in your `ControlPath`, or pass `-o ControlPath=none`.

## Hosts of another architecture

The host needs a scry built for its own architecture, which must be a file on
your machine. For an aarch64 host it is called `scry-aarch64`, and for an x86_64
host `scry-x86_64`. scry looks for it in:

1. the directory that scry itself is in, after following links
2. `$XDG_DATA_HOME/scry/agents/VERSION`, or `~/.local/share/scry/agents/VERSION`,
   where `VERSION` is what `scry --version` prints

`nix build .#static-multiarch` puts all the files in one directory. The file must
be the static build of the same version. The host runs it as root, so scry
refuses one that any user on your machine could have put there or can write to.

## Several hosts

Give `--host` again for each further host, and `run`, `check`, `probes`,
`doctor` and `flamegraph` work on all of them at once.

```
scry run --host ssh://user@web1 --host ssh://user@web10 --duration 10s -e 'tracepoint:sched:sched_switch /comm == "nginx"/ { @ = count(); }'
```

```
user@web1  | @: 412
user@web10 | @: 398
```

- Every line of text starts with its host. A `printf` that doesn't end its
  line shows once the host's next one does. Each line of `--json` has a
  `host` field, and folded stacks and flame graphs have the host as their
  first frame. Maps aren't added up across hosts.
- Each host has its own agent, limits and entry in the run log. So
  `--max-events 1000` on three hosts can print 3000 events, and `exit()`
  stops only the host it ran on.
- A host that fails is reported, and the others go on. scry then exits with
  a failure and names the hosts that failed. A flame graph is still drawn
  from the rest.
- Ctrl-C stops the run on every host and prints the results. A second one
  leaves at once.
- Hosts are checked eight at a time, and tracing starts once all have been
  checked. An unreachable host can hold this up for 15 seconds. Tracing
  starts on each host as soon as its agent is ready, so not at quite the same
  moment.
- Anything `ssh` or sudo asks is asked for one host at a time, before
  tracing starts anywhere. ssh first tries every host without asking
  (`BatchMode=yes`), then again those that wanted an answer. Ctrl-C at a sudo
  prompt cancels every host. With an `--ssh-command` that isn't plain `ssh`,
  hosts are checked one at a time.
- A login that has to be typed is reused for the run through ssh's
  `ControlMaster`. With that turned off, use a key or an ssh agent.
- `--approved` and `-p` are refused, since a plan hash and a process ID each
  belong to one host.

## The steps on the host

### 1. Preflight

One short `sh` script runs as your SSH user, without sudo. It prints
`key=value` lines with:

- the architecture, kernel release and user ID
- whether BTF is available
- whether sudo is installed, and whether it works without a password
- whether Python 3.8 or later is installed
- the `vm.memfd_noexec` setting
- the first temporary directory in which a file can be run

For the last one it tries `$TMPDIR`, `/tmp`, `/var/tmp` and `/dev/shm`,
because some of them may be mounted `noexec`. To test a directory, it creates
a `scry-check.XXXXXX` directory there, runs an empty script in it, and removes
it.

From that, scry refuses a host for which it has no build, an older
kernel, or no way to become root, and chooses how to start the copy.

### Sudo passwords

If `sudo -n` fails there, the next step runs under `sudo -S -p MARKER`
instead, which makes sudo read the password from the SSH session's input
and print a marker when it wants it. When the marker appears, scry asks
on your terminal:

```
[scry] sudo password for jack@truenas:
```

Nothing is shown as you type. Ctrl-C cancels. A wrong password is asked
again, as sudo itself allows, usually three times.

- The password only goes to sudo, over the SSH connection. scry only sends it
  when sudo asks, and only before the copy starts. The copy first prints a
  line as root, which is only possible once sudo is done, and scry sends the
  binary after that line. Nothing else can therefore be read as the password,
  and nothing that asks later gets it.
- It isn't stored, logged, put in the environment or on a command line,
  and the memory holding it is cleared once it has been sent.
- scry answers only sudo's password prompt. If the host asks anything else
  while sudo starts, such as for a one-time code, scry stops and says what
  was asked.
- sudo asks on every run, because it remembers a password per terminal or
  parent process, and each run has new ones. To avoid the prompt, allow sudo
  without a password, or log in as root with a key.

### 2. Sending the binary

scry starts one more remote command and writes the binary for the host to it. That
command runs under `sudo -n` (or `sudo -S`, as above), unless you logged in as
root. The whole bootstrap runs under sudo, because sudo closes inherited file
descriptors.

From memory, when Python 3.8+ is there and `vm.memfd_noexec` isn't 2:

1. Python reads exactly the binary's size from stdin into a memfd, an
   anonymous file in memory, named `scry`.
2. It runs the memfd with `execve`. The process shows up as `scry agent`,
   and `/proc/PID/exe` reads `/memfd:scry (deleted)`.

From a temporary file, when Python is missing, `vm.memfd_noexec` is 2,
running from memory fails (for example, a security module refuses it), or
you pass `--temp-file`:

1. A private directory `scry.XXXXXX` (mode 0700) is made in the temporary
   directory the preflight found, and the binary is copied into it.
2. The binary runs as `scry agent --remove PATH`. Its first act is to
   delete that file and its directory, after checking that the file is
   itself.

scry prints a notice naming the reason whenever it falls back to a file.
It never changes `vm.memfd_noexec` or any other setting.

The bytes of the binary go over the SSH connection only. Nothing else is
downloaded.

### 3. The agent

The copy is called the agent. It uses a small framed protocol over the stdin
and stdout of the SSH session. Both sides first check that their versions
match. The agent then receives one request (the script, its name and the
limits) and sends back replies.

- It compiles the script on the host, against that host's own kernel types.
- It loads and attaches the probes through `bpf(2)`. Nothing is pinned, so
  everything it loads goes away when it exits.
- It streams results back. If the connection is too slow, it drops `printf`
  events and counts them, rather than buffering without limit or slowing the
  traced system. The count is printed with the results.
- It leaves itself out of what it traces, along with the processes between
  it and its own SSH session (`sudo`, a shell, the `sshd` session processes).
  Otherwise a busy probe would mostly show scry's own output. The run says
  which processes it left out. `--include-self` traces them too.

`check`, `probes` and `doctor` send the agent in the same way, but `check` and
`probes` load and attach nothing. `doctor` attaches one probe for a moment to
test the kernel. The probe is on `syscalls:sys_enter_openat`, and only matches
a thread of scry's own (see "Tracepoint arguments" in `language.md`). scry
says so when it starts.

## How a run ends

The agent detaches its probes and exits in every one of these cases:

| What happens | What the agent does |
|---|---|
| The time limit, `exit()`, or `--max-events` | Stops, sends the results, exits |
| Ctrl-C on your machine | Your side asks the agent to stop. It sends the results and exits. A second Ctrl-C leaves at once, and the agent stops when its input closes |
| Your `scry` or `ssh` is killed, or the connection closes | Its input closes, so it stops at once and exits |
| The connection goes quiet without closing, such as when a laptop sleeps | Your side sends a small ping every 5 seconds. After 30 seconds without hearing anything, the agent stops the run. If it is still stuck sending results 10 seconds later, it exits |
| The agent itself is killed, even with `kill -9` | The kernel detaches everything when the process ends |

Detaching takes the kernel a moment for each probe, so a run with hundreds of
probes takes a while to finish. scry says so when this applies.

The remote suite in `tests/integration` checks each of these against test VMs,
and that nothing is left on the host afterwards: no process, no BPF program,
no file.

One small gap: if the agent is killed in the instant between starting from a
temporary file and deleting it, a `scry.XXXXXX` directory is left in the
temporary directory.

## What the host records

scry doesn't hide. Expect these traces of a run on the host:

- sshd logs the login, as for any SSH session.
- sudo logs the command it ran: a `python3 -c` or `sh -c` command line
  holding the bootstrap script.
- The process list shows `scry agent`, owned by root, for the length
  of the run.
- Security tools may flag a program run from memory, since malware uses
  the same technique. This is expected. Tell your security team about scry
  ahead of time, or use `--temp-file` on hosts where they'd rather see a file.

## What your machine records

Each `run` adds two lines to a local log, `$XDG_STATE_HOME/scry/runs.jsonl`
(or `~/.local/state/scry/runs.jsonl`). The first is written when the run
starts, with the time, user, host, script, imported files and limits. The
second is written when it ends, with the outcome. Only you can read the log,
and it never has trace output. SSH tunnels may not keep such a record
themselves.

## Plans and approval

`scry check` compiles the script on the host and shows what a run would
do: its probes, maps, limits, estimated memory, and a plan hash. The hash
covers the script, the files it imports, the limits, the probes and the
host.
`scry run --approved HASH` with the same arguments refuses to start if any
of them changed since.

The hash catches accidental changes between checking and running. It doesn't
prove that a person approved the run: anyone, an AI agent included, can copy
a hash. If an agent drives scry, approval belongs in that agent's own
permission prompt.

## Trace output is untrusted

Process names, paths and other traced strings come from the traced system and
may contain terminal escape codes or text written to mislead whoever reads
it, a person or an AI agent. scry escapes control characters in all text
from the host, and in `--json` output keeps traced values in their own
fields.
