# Open work

Choose by production impact. The list is unordered. Keep the [hard constraints](AGENTS.md#hard-constraints)
in mind when evaluating new features. Destructive actions, shell execution from
scripts and arbitrary file reads are out of scope.

## Tool examples

- [x] Fix library lookup in `gethostlatency`, `threadsnoop`, `ssllatency` and `sslsnoop`. They pass versioned names like `libssl.so.3`, but [find_binary](src/symbols.rs) expects a stem like `libssl` or an absolute path. Preserve the intended ABI when multiple versions are installed.
- [x] Cover [examples/tools](examples/tools/) in the Rust parser and tree-sitter checks. [EXAMPLES](src/runtime.rs), [just tree-sitter](justfile) and [the flake check](flake.nix) only cover top-level scripts. Check probe fields and attachment in Lima for tools whose kernel and library prerequisites are present.
- [x] Carry stack keys across pairs so `biostacks` can group completion latency by the issuing stack.
- [x] Support safe periodic reads of named kernel globals such as `avenrun` for `loads`.
- [ ] Read typed user structures for the requested sleep time in `naptime`.
- [x] Resolve syscall IDs by target ABI in `syscount`.
- [x] Symbolize individual user addresses for the thread entry point in `threadsnoop`.
- [ ] Support runtime lengths with a fixed upper bound in `buf()` for `undump`.

## Probes and stacks

- [ ] Names for user stacks of processes that exit within a second: `BPF_F_USER_BUILD_ID` and lookup by build ID.
- [ ] `interval` (and maybe `BEGIN`/`END`) as perf-event programs in the kernel, if userspace timing proves limiting.
- [ ] Prevent stale user stack names after exec, PID reuse or a change of mount namespace. [Stacks](src/runtime/stacks.rs) caches mappings by PID and symbol tables by path. Cover two processes with different binaries at the same path.

## Remote and hosts

- [ ] Handle large map snapshots and verbose probe listings without exceeding the [4 MiB frame limit](src/protocol/wire.rs). The [agent](src/remote/agent.rs) writes a whole reply per frame. Bound queued bytes as well as reply count and cover slow readers.
- [ ] Several hosts at once.
- [ ] Sending to a different architecture (would need both builds, perhaps embedded or fetched).
- [ ] Kubernetes nodes, and hosts without `sshd`.
- [ ] Shortcuts such as `gcp://`.
- [ ] Remote `doctor` without root or `sudo -n`, to explain what's missing (the preflight refuses now).

## Editors

- [ ] A TextMate grammar (VS Code, Sublime, `bat`, Shiki), and later GitHub Linguist, which needs the language in a few hundred repositories.
- [ ] A language server: diagnostics as you type from the checker, and probe completion and argument types from the host's BTF and tracefs. Decide what it can check without root, and whether it belongs in the main binary.

## Quality and release

- [ ] CI: run `nix flake check` on every push, and the VM tests where a runner allows KVM.
- [ ] Kernel matrix: VM tests on 5.8 itself (the oldest supported; the oldest test VM is 5.15) and on a 16 KiB page arm64 kernel.
- [ ] Integration tests of remote mode on arm64, which need an arm64 machine to run from.
- [ ] Fuzz the lexer, parser and checker: scripts may come from an AI agent, so they must never panic or hang.
- [ ] Measure probe overhead (per event, per map update, per ring buffer record) to ground the busy-probe warnings and docs.
- [ ] Split the largest files: root tests out of `runtime.rs`, and `codegen/lower.rs` and `types/mod.rs` by feature.
- [ ] Make `just vm-run` and `just vm-example` select the guest architecture as `just vm-test` does. Both currently copy the native binary even for an emulated arm64 guest.
- [ ] Publish checksummed static binaries for both architectures. Keep the package version shown by `--version` in sync with the release and include it in [Hello](src/protocol/mod.rs) alongside the wire protocol version.

## Longer-term ideas

- [ ] Exemplars: keep the stack and arguments of the slowest events per histogram bucket.
- [ ] A richer userspace stage with floats, joins and percentiles.
- [ ] Export to Arrow/Parquet, Perfetto or OpenTelemetry.
