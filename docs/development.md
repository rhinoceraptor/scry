# Developing scry

Use the Nix dev shell on NixOS. Avoid assumptions about `/usr/bin` or host
package managers. Build as a normal user. Never run `sudo cargo`.

## Builds and checks

The dev shell comes from `flake.nix` (nixpkgs Rust, no overlay). `.envrc` loads it through direnv: run `direnv allow` once, or use `nix develop`.

```sh
cargo build
cargo test                  # must pass without root
just coverage               # cargo test with coverage: summary and HTML report
cargo clippy --all-targets -- -D warnings
cargo fmt
nix build .#static          # static musl release binary in result/bin/scry
nix build .#static-aarch64  # cross-built for arm64 (from x86_64)
nix flake check             # build, tests, clippy, fmt and the tree-sitter grammar
just tree-sitter            # regenerate the tree-sitter grammar, test it, parse the examples
just vm-test VM             # root tests in a Lima VM, for its architecture
just itest VM               # integration tests against a Lima VM
just vm-run VM 5s 'SCRIPT'  # run a script in a VM
just vm-example VM NAME 10s # run an example in a VM
```

The dev shell's rustc has no musl target, so `cargo build --target ...-musl` won't work there. Use `nix build .#static`. It uses nixpkgs' `pkgsStatic` toolchain from the binary cache; the aarch64 build uses `pkgsCross.aarch64-multiplatform-musl.pkgsStatic`, which builds only the cross rustc locally.

## Lima

Use only the project's local test VMs for privileged or remote tracing.
Run one at a time. Leave unrelated Lima VMs alone.

| VM | Architecture | Kernel |
|---|---|---|
| `ubuntu-22` | x86_64 | 5.15 |
| `ubuntu-24` | x86_64 | 6.8 |
| `ubuntu-26` | x86_64 | 7.0.0-34-generic |
| `ubuntu-26-arm64` | aarch64, emulated | 7.0.0-34-generic |

The [Lima configs](../lima/) have no host mounts. `just vm-create VM` creates
and boots the guest twice to install and use its pinned kernel. For an existing
guest use `just vm-start VM`, `just vm-info VM` and `just vm-stop VM`.
Start with `ubuntu-26`. The run and example recipes copy a native binary.
`vm-test` selects a build for the guest architecture.

Lima's SSH config has a fixed `ControlPath` without the user.
A root connection can reuse the Lima user's master. Use `-o ControlPath=none`
when a separate connection is needed. Scry uses `%C`.

## Testing

- Unit tests: parser, type checker (with `FakeTarget` and fake BTF), instruction encoding, protocol, output.
- Snapshot tests: script in, `llvm-objdump`-style disassembly out (`codegen/lower.rs`).
- Root tests: `#[ignore]` tests in `runtime.rs` load programs into a real kernel. Run them with `just vm-test VM` on each VM.
- Integration tests: `tests/integration` (nushell, `just itest VM`). The language, every probe kind and the commands run on the VM with `--json`, using workloads started by `-c`. Remote mode runs from the host over SSH (delivery fallbacks, root, disconnects, cleanup after `kill -9`). Every test checks nothing is left on the VM. See [the integration guide](../tests/integration/README.md). Write tests against an x86_64 VM first.
- Coverage: `just coverage` runs the unprivileged tests under `cargo llvm-cov` and writes an HTML report to `target/llvm-cov/html`. The dev shell points `LLVM_COV` and `LLVM_PROFDATA` at the LLVM that nixpkgs' rustc was built with, since the shell's `llvm` may be older and can't read newer profiles. The root tests and integration tests aren't included, so `runtime.rs` and the other kernel-facing modules show low coverage.

A codegen change isn't finished until its output has passed the real verifier, on the x86_64 VM at least. If you can't run privileged tests, say so and provide the exact command to run. Never claim that untested codegen works.

When the verifier rejects a program, read the full log and explain the cause before changing any code.

Testing pitfalls:
- The nix build sandbox has no `/sys`, so unit tests must not read `/sys/devices/system/cpu/possible` or tracefs.
- On musl `pthread_t` is a pointer (not `Send`), and naming `libc::time_t` is deprecated. Only the static test build catches these, so run `just vm-test ubuntu-26` before committing runtime changes.
- libtest with `--test-threads=1` runs tests on the main thread, so a test's `comm` is the binary name. Read `/proc/thread-self/comm`.
- Root tests that wait a fixed time for a workload fail on the emulated arm64 VM, where loading is slow. Let the workload run until the run ends.
- In integration tests, quote numbers and durations passed as arguments, and remember that `-c` with shell syntax traces only the shell.

## Language and editor changes

Keep [the language reference](language.md) and both editors in sync with syntax changes.

- Update [Vim syntax](../editors/vim/syntax/scry.vim) and the [tree-sitter grammar](../editors/tree-sitter-scry/grammar.js), corpus and highlight queries. The external scanner in `src/scanner.c` mirrors `probe_spec` and the closing slash rule for predicates.
- Avoid overlapping highlight captures. Neovim uses the last match and Helix uses the first.
- Run `just tree-sitter` and commit the generated files. The flake checks that they match the grammar. The Rust tests `vim_syntax_knows_every_name` and `tree_sitter_highlights_know_every_name` check functions, keywords, builtins and probe kinds.
- Register portable top-level `examples/*.scry` in `EXAMPLES` in [runtime.rs](../src/runtime.rs). The parser test checks the list and the ignored root test loads every entry. [Tool ports](../examples/tools/README.md) have target-specific requirements and live in `TOOLS` in the same file. The ignored `tool_examples_attach` test checks and attaches them where prerequisites are available. Use `just vm-test ubuntu-26 tool_examples_attach --nocapture` to see skips.
