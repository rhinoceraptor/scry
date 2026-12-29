# Working on scry

Scry ships as one static binary with no runtime dependencies. It compiles
`.scry` scripts to eBPF on the Linux host being traced, locally or over SSH.
Prefer safety on a struggling production host, then speed of use during an incident.
One Rust crate, package `scrytrace`, binary and library `scry`.

## Working rules

- **Never run privileged or remote traces on the host or a real remote host.** Use only this project's local Lima VMs, one at a time. Leave other VMs alone. Never run `sudo cargo`.
- Ask before changing the hard constraints below or [Decisions and why](docs/architecture.md#decisions-and-why).
- Target Linux 5.8+ with BTF on x86_64 and aarch64. Keep architecture details in `src/arch.rs`. Don't assume 4 KiB pages.
- Treat trace output as untrusted. Escape it, never use it to approve runs, and report data loss. Keep diagnostic codes stable. The remote protocol has no version of its own: `protocol::VERSION` is the one in `Cargo.toml`. Don't bump it for protocol changes until scry has users.
- Record decisions by topic in the relevant doc. Update [TODO.md](TODO.md) as work is completed.
- Commit at sensible stopping points with a short summary. Keep commits to 500 lines of code or fewer, excluding tests and lock files. Keep the commit message to one, short line. No commit body or attribution line.

## Hard constraints

- Never put LLVM, clang, libbpf, bcc, libelf, bpftool or bpftrace into the product, whether at build time, link time or runtime. The dev shell may include them for checking our work, for example `llvm-objdump` and `bpftool`. Prefer pure-Rust crates, and ask before adding any crate that links C.
- The release binary must be fully static (musl).
- **Observe only.** Never emit helpers that change system behavior, including `bpf_override_return`, `bpf_send_signal`, `bpf_send_signal_thread` and `bpf_probe_write_user`. Keep an allowlist of helpers in `codegen`, and test that nothing outside it can be emitted. Two exceptions, as other tracers do. A USDT probe guarded by a semaphore may be enabled through the kernel's uprobe reference counter (`ref_ctr_offset`). The kernel raises the semaphore in each process while the probe is attached and lowers it on detach; we never write to a process ourselves. And `socket_cookie()` may call `bpf_get_socket_cookie`, with which the kernel gives a socket an ID if it has none, on sockets the traced function is using only. `check` and `run` say when either happens.
- **Always bounded.** Every run has caps on probes, map memory and output (`--max-events`). Users can raise a cap explicitly, but can't end up without one by accident. The time limit is the exception: there is none unless `--duration` is given, so a run lasts until Ctrl-C, `exit()` or another cap. A run with no probes, no intervals and no time limit stops right after `BEGIN`.
- **Leave nothing behind.** Never pin BPF objects. Probes must detach when the process exits, is killed or loses its connection.
- Aim for "bpftrace-like", not bpftrace-compatible. Don't add a feature only because bpftrace has it.
- ply is GPL-2.0. Read it for ideas, but don't copy or closely translate its code.

## Development

Use `nix develop` if direnv isn't loaded. `cargo test` must work without root.
Use `nix flake check` for the full unprivileged checks and `nix build .#static` for releases.

- [Build, VM and test guide](docs/development.md) · [Integration tests](tests/integration/README.md). Run `just vm-test ubuntu-26` before committing runtime changes. Use `just vm-run` for scripts and `just itest` for integration tests.
- [Compiler and verifier](docs/ebpf.md). Codegen must pass the real verifier in at least an x86_64 VM. Read the full rejection log and explain the cause before editing. If blocked, report what remains unverified and the exact command to run.
- [Language](docs/language.md) · [Example checks](docs/development.md#language-changes).
- [Architecture and source map](docs/architecture.md) · [Remote mode](docs/remote.md).
