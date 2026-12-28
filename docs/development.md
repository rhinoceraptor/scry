# Developing scry

Use the Nix dev shell on NixOS. Avoid assumptions about `/usr/bin` or host
package managers. Build as a normal user. Never run `sudo cargo`.

## Builds and checks

The dev shell comes from `flake.nix`. `.envrc` loads it through direnv: run `direnv allow` once, or use `nix develop`.

The flake follows [rust-nix-template](https://github.com/srid/rust-nix-template): `flake-parts`, with one module per part in `nix/modules` (`rust.nix` for the packages, `devshell.nix`, `pre-commit.nix`, `tree-sitter.nix`). [rust-flake](https://github.com/juspay/rust-flake) builds the crate with crane. The toolchain comes from rust-overlay and is pinned in `rust-toolchain.toml`, which also lists the two musl targets and `llvm-tools-preview`. Change the Rust version there, and run `nix flake update rust-overlay` if rust-overlay doesn't have that version yet. The dev shell holds everything the checks, VM tests and integration tests need (Lima, QEMU, OpenSSH, util-linux, tree-sitter), so CI can run them with `nix develop -c`. Entering the shell installs a git pre-commit hook that runs rustfmt and nixfmt.

```sh
cargo build
cargo test                  # must pass without root
just coverage               # cargo test with coverage: summary and HTML report
cargo clippy --all-targets -- -D warnings
cargo fmt
nix build .#static          # static musl release binary in result/bin/scry
nix build .#static-aarch64  # cross-built for arm64 (from x86_64)
nix flake check             # build, tests, clippy, docs, fmt, static build, tree-sitter grammar
nix build .#coverage        # unprivileged test coverage as lcov, for CI
just tree-sitter            # regenerate the tree-sitter grammar, test it, parse the examples
just vm-test VM             # root tests in a Lima VM, for its architecture
just itest VM               # integration tests against a Lima VM
just itest-coverage VM      # the same, with coverage of scry on the VM and over SSH
just coverage-all VM        # unit and integration coverage in one report
just vm-run VM 5s 'SCRIPT'  # run a script in a VM
just vm-example VM NAME 10s # run an example in a VM
```

The static packages build with Cargo's `dist` profile, which keeps the binary small: stripped, fat LTO, one codegen unit and `opt-level = "s"`. That roughly halves its size, from 6.9 MiB to 3.4 MiB on x86_64. Remote mode sends the binary over SSH on every run, so a smaller one starts tracing sooner. Panics still unwind, so cleanup guards still run: the terminal leaves raw mode after a sudo prompt, and a `-c` command gets SIGTERM before SIGKILL. `opt-level = "z"` would save about 300 KiB more, but it could slow event handling on a busy host. `panic = "abort"` would save about 400 KiB more, but those guards would no longer run. Tests and `just itest` still build with `--release`, which compiles much faster. A stripped binary's panic backtraces have no function names: to debug one, rebuild the same commit with `CARGO_PROFILE_DIST_STRIP=none cargo build --profile dist --target x86_64-unknown-linux-musl`.

Release builds come from `nix build .#static`: crane with `CARGO_BUILD_TARGET` set to the host's musl target and `+crt-static`, linked with Rust's own crt objects and musl. `static-aarch64` cross-links with the aarch64 musl cc from `pkgsCross` (from the binary cache). `cargo build --target x86_64-unknown-linux-musl` also works in the dev shell, for a quick look at musl-only errors.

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
- Property tests: [proptest](https://docs.rs/proptest), in a `props` module beside each file's unit tests, run by `cargo test`. They cover what must hold for any input: escaping loses nothing and lets no control character through, frames and histogram ranges, `printf` and `strftime` formats, and that generated scripts, with branches, unrolled and counted loops, `break` and `bpf_loop` callbacks, on targets with and without `bpf_loop`, on tracepoints, kprobes, kretprobes, `fentry` and `fexit`, reading kernel structs through pointers, nested and anonymous members, bitfields and arrays indexed by variables, compile to bytecode that [`codegen::validate`](ebpf.md#bytecode-validation) accepts or fail with a diagnostic inside the script. Parsers of what the traced host gives us (BTF, ELF symbols, USDT notes, the linker cache) are fed damaged copies of valid input, since random bytes stop at the magic number. Scripts are fuzzed the same way (`syntax::parser` props): random text, the language's tokens in any order, and the examples and generated scripts damaged by deleting, replacing, repeating many times, or swapping words for others of their kind, must each parse, check and compile or give a diagnostic inside the script, within 5 seconds. They run on `syntax::on_script_stack`, as scry does, which gives the checker the stack the deepest allowed script needs. A stack overflow aborts the test binary rather than failing a test; to find the script, write each case to a file before trying it. Shared strategies for protocol values are in `protocol::strategies`. Run more cases with `PROPTEST_CASES=10000 cargo test props`. A failure saves its seed under `proptest-regressions/`; commit that file with the fix so the case is tried first from then on.
- Proofs: [Kani](https://model-checking.github.io/kani/) proofs in a `proofs` module behind `#[cfg(kani)]`, run by `just kani` (x86_64 only; the flake packages Kani's release bundle with the toolchain it pins). They check every input up to a size, not samples: instruction encoding puts each field in its place, and `codegen::validate` never panics on one instruction or a one-slot function. `just kani` gives each proof 5 minutes and, with a systemd user session, caps it at `KANI_MEMORY` (8G), since Kani has no limit of its own and a proof that grows too big takes all the memory. Kani's cost grows steeply with input size and with heap structures, so keep proofs small and pure:
  - Stub out message formatting with `#[kani::stub(std::fmt::format, ...)]`. Formatting alone kept the `decode` proof from finishing; with the stub it takes 6 seconds.
  - `validate::bytecode` on two slots ran out of 16 GB, so longer functions are left to the property tests.
  - `places::element_address` through `types::evaluate` didn't finish in 10 minutes even with constant element sizes. The root tests cover it against the real verifier instead.
  - Verus could prove `bytecode` for any length, but only after rewriting it into Verus's subset with loop invariants that every change must keep up. That isn't worth it while codegen still changes, and the kernel verifier already stands behind everything we emit.
- Root tests: `#[ignore]` tests in `runtime.rs` load programs into a real kernel. Run them with `just vm-test VM` on each VM. `generated_scripts_pass_the_verifier` loads scripts from the property tests' generator (`codegen::strategies`) on `openat` and on `vfs_read` and `vfs_write` through every kind of kernel function probe, with and without `bpf_loop`, so the verifier judges what `codegen::validate` can't. It fails if the verifier rejects a script, or if a probe never loads at all; a verifier that gives up on too many paths is counted, not failed. It tries 200; for more, run the test binary in the VM with `sudo env SCRY_GENERATED_SCRIPTS=1000`. `kernel_arithmetic_matches_userspace` checks that programs compute what they should, which the verifier can't: generated expressions over every operator and cast, with inputs at the edges of each width, are printed from `BEGIN`, through `types::evaluate`, and from a probe on a system call that passes the same inputs, and the two must agree. It tries 25 scripts of 16 expressions; set `SCRY_ARITHMETIC_SCRIPTS` for more. `struct_reads_match_userspace` does the same for kernel structs: `kprobe`, `kretprobe`, `fentry` and `fexit` on `vfs_read` print members of `curtask` and of the file a thread reads, including indexes past an array's end, and each must equal what the test knows from `getpid`, `stat`, `fcntl` and the like. `reports_every_event_it_loses` overloads the ring buffer with a million system calls and checks that every event `count()` saw was printed or reported lost, also when the time limit stops the run while events are still coming, and that the run stops on time. `estimates_at_least_the_map_memory_the_kernel_charges` loads every kind of map scry makes, at several sizes, and checks the estimate `--max-map-memory` uses is never below the `memlock:` the kernel reports for it.
- Integration tests: `tests/integration`, a Cargo test target of `#[ignore]`d tests using `assert_cmd` (`just itest VM`). The language, every probe kind and the commands run on the VM with `--json`, using workloads started by `-c`. Remote mode runs from the host over SSH (delivery fallbacks, root, disconnects, cleanup after `kill -9`). Every test checks nothing is left on the VM: no scry process or temp copy, none of our programs or maps, no kprobe or uprobe made through tracefs, nothing pinned. `kills` kills scry at random moments of runs of several kinds, timed from a whole run, and checks after each. See [the integration guide](../tests/integration/README.md). Write tests against an x86_64 VM first.
- Coverage: `cargo llvm-cov`, using the toolchain's `llvm-tools-preview`, whose `llvm-cov` matches rustc's LLVM. The shell's `llvm` may be older and can't read newer profiles. Each recipe starts afresh and writes its own HTML report:
  - `just coverage`: the unprivileged tests, in `target/llvm-cov/unit`. `runtime.rs` and the other kernel-facing modules show low coverage here.
  - `just itest-coverage VM`: the integration tests, with an instrumented static scry whose profiles from the VM are fetched afterwards (see [the integration guide](../tests/integration/README.md#coverage)), in `target/llvm-cov/integration`.
  - `just coverage-all VM`: both in one report, in `target/llvm-cov/all`. A report only reads profiles from binaries built with the flags it is given, so the unit tests are built here the way the integration tests are, release for musl.

  The root tests in `runtime.rs` aren't included in any of them.

A codegen change isn't finished until its output has passed the real verifier, on the x86_64 VM at least. If you can't run privileged tests, say so and provide the exact command to run. Never claim that untested codegen works.

When the verifier rejects a program, read the full log and explain the cause before changing any code.

Testing pitfalls:
- The nix build sandbox has no `/sys`, so unit tests must not read `/sys/devices/system/cpu/possible` or tracefs.
- On musl `pthread_t` is a pointer (not `Send`), and naming `libc::time_t` is deprecated. Only a musl build catches these (`nix build .#static-tests`, or `cargo build --target x86_64-unknown-linux-musl`), so run `just vm-test ubuntu-26` before committing runtime changes.
- libtest with `--test-threads=1` runs tests on the main thread, so a test's `comm` is the binary name. Read `/proc/thread-self/comm`.
- Root tests that wait a fixed time for a workload fail on the emulated arm64 VM, where loading is slow. Let the workload run until the run ends.
- In integration tests, remember that `-c` with shell syntax traces only the shell. They copy scry to the VM, so it must be a musl build: `just itest` passes `--target`, and the tests refuse a dynamically linked binary.

## Language and editor changes

Keep [the language reference](language.md) and both editors in sync with syntax changes.

- Update [Vim syntax](../editors/vim/syntax/scry.vim) and the [tree-sitter grammar](../editors/tree-sitter-scry/grammar.js), corpus and highlight queries. The external scanner in `src/scanner.c` mirrors `probe_spec` and the closing slash rule for predicates.
- Avoid overlapping highlight captures. Neovim uses the last match and Helix uses the first.
- Run `just tree-sitter` and commit the generated files. The flake checks that they match the grammar. The Rust tests `vim_syntax_knows_every_name` and `tree_sitter_highlights_know_every_name` check functions, keywords, builtins and probe kinds.
- Register portable top-level `examples/*.scry` in `EXAMPLES` in [runtime.rs](../src/runtime.rs). The parser test checks the list and the ignored root test loads every entry. [Tool ports](../examples/tools/README.md) have target-specific requirements and live in `TOOLS` in the same file. The ignored `tool_examples_attach` test checks and attaches them where prerequisites are available. Use `just vm-test ubuntu-26 tool_examples_attach --nocapture` to see skips.
