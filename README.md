scry
----

A bpftrace- and DTrace-like tracer for Linux.

scry compiles a short awk-like script to eBPF. It can run on the local machine as you
would with DTrace or bpftrace, or over SSH on a remote machine.

It is meant for an engineer in the middle of an incident: point it at a host over SSH,
ask a question, get an answer, and leave nothing behind.

```sh
# Which processes make the most system calls? (Ctrl-C to stop)
sudo scry run -e 'tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }'

# The same on another host, over SSH, for ten seconds
scry run --host web1 --duration 10s \
  -e 'tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }'

# Who opens /etc/passwd?
scry run --host web1 -e 'tracepoint:syscalls:sys_enter_openat
  /str(args.filename) == "/etc/passwd"/ { printf("%d %s\n", pid, comm); }'
```

## Commands

| Command | Does |
|---|---|
| `run` | Runs a script until Ctrl-C, `exit()`, `--duration` or another limit, then prints its maps |
| `check` | Compiles a script against the host's kernel and shows what a run would do: probes, maps, limits, memory and a plan hash. Loads nothing |
| `probes [PATTERN] [-v]` | Lists the host's tracepoints and kernel functions, such as `scry probes 'syscalls:*open*' -v` or `scry probes 'fexit:vfs_read' -v`, with their arguments. `'uprobe:bash:*'` lists a program's functions, `'uprobe:/opt/app/lib/lib*.so:*publish*'` those of every matching library, and `'usdt:/path/to/program'` its USDT probes |
| `doctor` | Checks whether a host can be traced: kernel, privileges, tracefs, BTF, lockdown, and whether syscall entry probes run on every CPU |

A script comes from `-e 'SCRIPT'`, a file, or stdin. Every command takes
`--host HOST` to work on another machine over SSH, and `--json` for one JSON
object per line.

## Requirements

- Linux 5.8 or later on x86_64 or aarch64, with BTF
  (`/sys/kernel/btf/vmlinux`) to read kernel functions' arguments. `fentry`
  and `fexit` probes need 6.0 or later on aarch64.
- Root, or `CAP_BPF` and `CAP_PERFMON`, on the traced host. Over SSH: a root
  login, or `sudo` (scry asks for its password on your terminal if it
  wants one).
- For remote runs, the same architecture on both ends.

## Safety

- **Observe only.** scry can't change what the system does: no signals,
  no changed return values, no writes to memory, no running commands. The
  one exception: for a USDT probe guarded by a semaphore, the kernel raises
  the semaphore while the probe is attached, and scry warns when it does.
- **Always bounded.** Every run has caps on probes, map memory and printed
  events, shown by `check` and raised only on request. Probes that fire
  very often, such as `raw_syscalls:sys_enter`, get a warning when nothing
  filters them.
- **Leaves nothing behind.** Nothing is installed or pinned. Probes detach
  when scry exits, is killed, or loses its connection.
- **Trace output is untrusted.** Control characters in traced strings are
  escaped, so they can't reach your terminal.
- **Recorded.** Each run is logged on your machine: time, user, host, script,
  limits and outcome, but no trace output.

Loading eBPF as root is still a production action. Get scry approved for
use ahead of time, and follow your normal change process.

## Documentation

- [The language](docs/language.md): probes, predicates, maps, pairs and actions
- [Remote mode](docs/remote.md): exactly what happens on a host you trace
  over SSH, and what it records
- [Examples](examples/): scripts to start from

## Editors

`editors/vim` has syntax highlighting and filetype detection for Vim and
Neovim, for `*.scry` files and scripts starting with `#!/usr/bin/env scry`.
With vim-plug:

```vim
Plug 'rhinoceraptor/scry', { 'rtp': 'editors/vim' }
```

Or with Vim's own packages, from a checkout:

```sh
mkdir -p ~/.vim/pack/scry/start
ln -s "$PWD/editors/vim" ~/.vim/pack/scry/start/scry
```

For Neovim, use `~/.local/share/nvim/site/pack/scry/start` instead.

`editors/tree-sitter-scry` is a tree-sitter grammar with highlight and fold
queries, for Neovim, Helix and other editors that use tree-sitter. Its
[README](editors/tree-sitter-scry/README.md) says how to set it up.

## Building

Development uses Nix. `nix develop` gives a shell with the tools, and
`nix build .#static` builds the static release binary in `result/bin/scry`.
`cargo test` runs without root. See the [development guide](docs/development.md)
for test VMs, the [architecture guide](docs/architecture.md) for internals,
and [TODO.md](TODO.md) for open work.

## License

MPL-2.0. Generated eBPF programs declare the license `Dual MPL/GPL`, which
the kernel requires for the tracing helpers they use.
