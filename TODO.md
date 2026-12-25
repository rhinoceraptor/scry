# Open work

Choose by production impact. The list is unordered. Keep the [hard constraints](AGENTS.md#hard-constraints)
in mind when evaluating new features. Destructive actions, shell execution from
scripts and arbitrary file reads are out of scope.

## Tool examples

- [x] Match versioned library names exactly in `gethostlatency`, `threadsnoop`, `ssllatency` and `sslsnoop`.
- [x] Parse [all tools](examples/tools/) in Rust and tree-sitter, and check fields and attachments in [Lima](docs/development.md#testing) where prerequisites are present.
- [x] Carry stack keys across pairs so `biostacks` can group completion latency by the issuing stack.
- [x] Support safe periodic reads of named kernel globals such as `avenrun` for `loads`.
- [x] Read typed user structures for the requested sleep time in `naptime`.
- [x] Resolve syscall IDs by target ABI in `syscount`.
- [x] Symbolize individual user addresses for the thread entry point in `threadsnoop`.
- [x] Support runtime lengths with a fixed upper bound in `buf()` for `undump`.

## Probes and stacks

- [x] Names for user stacks of processes that exit within a second: `BPF_F_USER_BUILD_ID` and lookup by build ID, behind `--build-ids`.
- [ ] `interval` (and maybe `BEGIN`/`END`) as perf-event programs in the kernel, if userspace timing proves limiting.
- [x] Prevent stale user stack names after exec, PID reuse or a change of mount namespace. [Stacks](src/runtime/stacks.rs) caches mappings by PID and symbol tables by path. Cover two processes with different binaries at the same path.

## etc
- [ ] Make this wildcard work: 
```
~/git/rust/scry main* ⇡
nix-shell-env ❯ sudo ./result/bin/scry probes "kprobe:zpl_open*"
kprobe:zpl_open

~/git/rust/scry main* ⇡
nix-shell-env ❯ sudo ./result/bin/scry probes "kretprobe:zpl_open*"
kretprobe:zpl_open

~/git/rust/scry main* ⇡
nix-shell-env ❯ sudo ./result/bin/scry probes "k*probe:zpl_open*"
No probes match.
```
## Remote and hosts

- [x] Hosts where sudo wants a password: ask on the terminal and answer sudo's prompt, before anything else is sent.
- [ ] Handle large map snapshots and verbose probe listings without exceeding the [4 MiB frame limit](src/protocol/wire.rs). The [agent](src/remote/agent.rs) writes a whole reply per frame. Bound queued bytes as well as reply count and cover slow readers.
- [ ] Several hosts at once.
- [ ] Sending to a different architecture (would need both builds, perhaps embedded or fetched).
- [ ] Kubernetes nodes, and hosts without `sshd`.
- [ ] Shortcuts such as `gcp://`.
- [ ] Remote `doctor` without root or any sudo, to explain what's missing (the preflight refuses now).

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
