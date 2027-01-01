# Developing scry

Use the Nix dev shell on NixOS. Avoid assumptions about `/usr/bin` or host
package managers. Build as a normal user. Never run `sudo cargo`.

## Builds and checks

The dev shell comes from `flake.nix`. `.envrc` loads it through direnv: run `direnv allow` once, or use `nix develop`.

The flake follows [rust-nix-template](https://github.com/srid/rust-nix-template). It uses `flake-parts`, with one module per part in `nix/modules` (`rust.nix` for the packages, `devshell.nix`, `pre-commit.nix`). [rust-flake](https://github.com/juspay/rust-flake) builds the crate with crane.

The toolchain comes from rust-overlay and is pinned in `rust-toolchain.toml`, which also lists the two musl targets and `llvm-tools-preview`. Change the Rust version there. If rust-overlay doesn't have that version yet, run `nix flake update rust-overlay`.

The dev shell has everything that the checks, VM tests and integration tests need (Lima, QEMU, OpenSSH, util-linux), so CI can run them with `nix develop -c`. Entering the shell installs a git pre-commit hook that runs rustfmt and nixfmt.

```sh
cargo build
cargo test                  # must pass without root
just fuzz                   # coverage-guided fuzzing, 60 seconds per target
just coverage               # cargo test with coverage: summary and HTML report
cargo clippy --all-targets -- -D warnings
cargo fmt
nix build .#static          # static musl release binary in result/bin/scry
nix build .#static-aarch64  # cross-built for arm64 (from x86_64)
nix flake check             # build, tests, clippy, docs, fmt, static build
nix build .#coverage        # unprivileged test coverage as lcov, for CI
just vm-test VM             # root tests in a Lima VM, for its architecture
just itest VM               # integration tests against a Lima VM
just itest-coverage VM      # the same, with coverage of scry on the VM and over SSH
just coverage-all VM        # unit and integration coverage in one report
just vm-run VM 5s 'SCRIPT'  # run a script in a VM
just vm-example VM NAME 10s # run an example in a VM
```

The static packages are built with Cargo's `dist` profile, which keeps the binary small. It strips the binary, and uses fat LTO, one codegen unit and `opt-level = "s"`. This roughly halves the size, from 6.9 MiB to 3.4 MiB on x86_64. Remote mode sends the binary over SSH on every run, so a smaller one starts tracing sooner.

- Panics still unwind, so that cleanup guards run: the terminal leaves raw mode after a sudo prompt, and a `-c` command gets SIGTERM before SIGKILL. `panic = "abort"` would save about 400 KiB more, but those guards would no longer run.
- `opt-level = "z"` would save about 300 KiB more, but it could slow down event handling on a busy host.
- Tests and `just itest` still build with `--release`, which compiles much faster.
- The panic backtraces of a stripped binary have no function names. To debug one, rebuild the same commit with `CARGO_PROFILE_DIST_STRIP=none cargo build --profile dist --target x86_64-unknown-linux-musl`.

Release builds come from `nix build .#static`. This uses crane, with `CARGO_BUILD_TARGET` set to the host's musl target and `+crt-static`, and links with Rust's own crt objects and musl. `static-aarch64` cross-links with the aarch64 musl cc from `pkgsCross`, which is in the binary cache. To quickly check for errors that only happen on musl, `cargo build --target x86_64-unknown-linux-musl` also works in the dev shell.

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

- Unit tests cover the parser, the type checker (with `FakeTarget` and fake BTF), instruction encoding, the protocol and the output.
- Snapshot tests compile a script and compare its disassembly, in the style of `llvm-objdump` (`codegen/lower/tests.rs`).
- Property tests use [proptest](https://docs.rs/proptest) and are run by `cargo test`. They are in a `props` module next to the unit tests of each file, and check what must be true for any input. Strategies for protocol values that several of them use are in `protocol::strategies`.
  - Output: escaping loses nothing and lets no control character through. Frames, the ranges of histograms, and `printf` and `strftime` formats are also covered.
  - Codegen: generated scripts either compile to bytecode that [`codegen::validate`](ebpf.md#bytecode-validation) accepts, or fail with a diagnostic inside the script. The scripts have branches, unrolled and counted loops, `break` and `bpf_loop` callbacks. They are compiled for targets with and without `bpf_loop`, on tracepoints, kprobes, kretprobes, `fentry` and `fexit`. They read kernel structs through pointers, with nested and anonymous members, bitfields, and arrays that are indexed by variables.
  - Data from the traced host: the parsers for BTF, ELF symbols, USDT notes and the linker cache get damaged copies of valid input. Random bytes wouldn't get past the magic number.
  - Script fuzzing (`syntax::parser` props): every input must parse, check and compile, or give a diagnostic inside the script, within 5 seconds. The inputs are random text, the tokens of the language in any order, and damaged copies of the examples and of generated scripts. The damage is to delete words, replace them, repeat them many times, or swap them for others of their kind.
  - The fuzzing tests run on `syntax::on_script_stack`, as scry does, which gives the checker enough stack for the deepest script that is allowed. A stack overflow aborts the test binary instead of failing a test. To find the script that caused one, write each case to a file before trying it.
  - To run more cases, use `PROPTEST_CASES=10000 cargo test props`. A failure saves its seed under `proptest-regressions/`. Commit that file with the fix, so that the case is tried first from then on.
- Fuzzing looks for input that makes scry panic, hang, overflow its stack or print something unsafe. `src/fuzzing.rs` has one function per target, which takes any bytes and panics if scry handles them wrongly. Two things run these functions:
  - `cargo test` runs them on damaged copies of valid input (`fuzzing::props`), so every change gets a quick check.
  - `just fuzz` runs them under libFuzzer, which finds inputs that reach new code. It starts from the same valid input. `just fuzz script btf` runs only those targets, and `FUZZ_SECONDS=600` changes the time for each from 60 seconds.

  | Target | Input |
  |---|---|
  | `script` | Scripts, which are checked and compiled |
  | `replies` | Replies from an agent, printed in every format |
  | `folded` | Folded stacks, drawn as a flame graph |
  | `btf` | The kernel's types and a module's, and scripts that use them |
  | `tracepoint` | The `format` file of a tracepoint, and scripts that read its fields |
  | `proc_text` | `/proc/kallsyms`, `/proc/PID/maps`, `/etc/passwd` and similar lists |
  | `elf_file` | ELF files: symbols, USDT notes, build IDs, instructions; and the linker's cache |
  | `host_checks` | The answers of a remote host's preflight, and the command made from them |
  | `bytecode` | Programs, for `codegen::validate` |
  | `formats` | `printf` and `strftime` formats |
  | `map_entries` | The keys and values of maps |

  - To add a target, write its function in `src/fuzzing.rs`, list it with some valid input in `fuzzing/props.rs`, and add a file in `fuzz/fuzz_targets` and a `[[bin]]` in `fuzz/Cargo.toml`.
  - A failing input is saved in `fuzz/artifacts/TARGET`. Run `RUSTC_BOOTSTRAP=1 cargo fuzz run TARGET FILE` to try it again, and `cargo fuzz tmin` in the same way to make it smaller. Add a unit test for the cause with the fix. The corpus, logs and artifacts aren't committed.
  - `fuzz/` is a workspace of its own, because `libfuzzer-sys` compiles C++ (libFuzzer). It must never become a dependency of scry itself. Its `Cargo.lock` starts from a copy of ours, so that both test the same versions: after changing ours, copy it there and run `cargo fuzz build`.
  - Nothing here runs what it compiles or loads it into the kernel, so it is safe on the host. Don't add a target that calls `session::execute` or `agent::serve`, which would trace the host.
- Proofs use [Kani](https://model-checking.github.io/kani/). They are in a `proofs` module behind `#[cfg(kani)]`, and `just kani` runs them (only on x86_64). The flake packages Kani's release bundle with the toolchain that it pins. The proofs check every input up to a certain size, rather than samples. They show that instruction encoding puts each field in its place, and that `codegen::validate` never panics on one instruction or a function with one slot.

  `just kani` gives each proof 5 minutes. If there is a systemd user session, it also limits each to `KANI_MEMORY` (8G). Kani has no memory limit of its own, so a proof that grows too large would take all the memory. The cost of a proof grows steeply with the size of the input and with structures on the heap, so keep proofs small and pure:
  - Replace the formatting of messages with a stub, using `#[kani::stub(std::fmt::format, ...)]`. Formatting by itself kept the `decode` proof from finishing. With the stub, it takes 6 seconds.
  - `validate::bytecode` on two slots ran out of memory at 16 GB, so longer functions are left to the property tests.
  - `places::element_address` through `types::evaluate` didn't finish in 10 minutes even with constant element sizes. The root tests cover it against the real verifier instead.
  - Verus could prove `bytecode` for any length, but only if it is first rewritten in Verus's subset, with loop invariants that every change must keep up to date. That isn't worth it while codegen still changes, and the kernel verifier already checks everything that we emit.
- Root tests are the `#[ignore]`d tests in `runtime/tests.rs`, which load programs into a real kernel. Run them with `just vm-test VM` on each VM. These are the larger ones:
  - `generated_scripts_pass_the_verifier` loads scripts from the generator of the property tests (`codegen::strategies`), so that the verifier checks what `codegen::validate` can't. The scripts are on `openat`, and on `vfs_read` and `vfs_write` through every kind of kernel function probe, with and without `bpf_loop`. The test fails if the verifier rejects a script, or if some probe never loads at all. If the verifier gives up because there are too many paths, that is counted but isn't a failure. It tries 200 scripts. For more, run the test binary in the VM with `sudo env SCRY_GENERATED_SCRIPTS=1000`.
  - `kernel_arithmetic_matches_userspace` checks that programs calculate the right results, which the verifier can't do. It generates expressions with every operator and cast, and inputs at the limits of each width. `BEGIN` prints them through `types::evaluate`, and a probe on a system call that passes the same inputs prints them from the kernel. The two must be equal. It tries 25 scripts of 16 expressions. Set `SCRY_ARITHMETIC_SCRIPTS` for more.
  - `struct_reads_match_userspace` does the same for kernel structs. `kprobe`, `kretprobe`, `fentry` and `fexit` on `vfs_read` print members of `curtask` and of the file that a thread reads, including array elements past the end. Each must equal what the test knows from `getpid`, `stat`, `fcntl` and similar calls.
  - `reports_every_event_it_loses` overloads the ring buffer with a million system calls. It checks that every event seen by `count()` was either printed or reported as lost, even if the time limit stops the run while events are still coming. It also checks that the run stops on time.
  - `estimates_at_least_the_map_memory_the_kernel_charges` loads every kind of map that scry makes, in several sizes. The estimate used by `--max-map-memory` must never be below the `memlock:` that the kernel reports.
- Integration tests are in `tests/integration`, a Cargo test target of `#[ignore]`d tests that use `assert_cmd` (`just itest VM`). See [the integration guide](../tests/integration/README.md). Write tests against an x86_64 VM first.
  - The tests of the language, of every kind of probe and of the commands run on the VM with `--json`, on workloads started by `-c`.
  - The tests of remote mode run on the host and use SSH. They cover delivery fallbacks, root, disconnects and cleanup after `kill -9`.
  - `kills` kills scry at random moments of several kinds of runs. It times a whole run first to choose the moments.
  - Every test checks that nothing is left on the VM: no scry process or temp copy, none of our programs or maps, no kprobe or uprobe made through tracefs, and nothing pinned.
- Coverage uses `cargo llvm-cov` with the toolchain's `llvm-tools-preview`, whose `llvm-cov` matches the LLVM of rustc. The `llvm` in the shell may be older, and can't read newer profiles. Each recipe starts from nothing and writes its own HTML report:
  - `just coverage` runs the unprivileged tests and writes to `target/llvm-cov/unit`. `runtime.rs` and the other modules that use the kernel show low coverage here.
  - `just itest-coverage VM` runs the integration tests with an instrumented static scry, and writes to `target/llvm-cov/integration`. It fetches the profiles from the VM afterwards (see [the integration guide](../tests/integration/README.md#coverage)).
  - `just coverage-all VM` puts both in one report, in `target/llvm-cov/all`. A report only reads profiles from binaries that were built with the same flags. The unit tests are therefore built in the same way as the integration tests here, in release mode for musl.

  The root tests in `runtime/tests.rs` aren't included in any of them.

A codegen change isn't finished until its output has passed the real verifier, on the x86_64 VM at least. If you can't run privileged tests, say so and provide the exact command to run. Never claim that untested codegen works.

When the verifier rejects a program, read the full log and explain the cause before changing any code.

Testing pitfalls:
- The nix build sandbox has no `/sys`, so unit tests must not read `/sys/devices/system/cpu/possible` or tracefs.
- On musl `pthread_t` is a pointer (not `Send`), and naming `libc::time_t` is deprecated. Only a musl build catches these (`nix build .#static-tests`, or `cargo build --target x86_64-unknown-linux-musl`), so run `just vm-test ubuntu-26` before committing runtime changes.
- libtest with `--test-threads=1` runs tests on the main thread, so a test's `comm` is the binary name. Read `/proc/thread-self/comm`.
- Root tests that wait a fixed time for a workload fail on the emulated arm64 VM, where loading is slow. Let the workload run until the run ends.
- In integration tests, remember that `-c` with shell syntax traces only the shell. They copy scry to the VM, so it must be a musl build: `just itest` passes `--target`, and the tests refuse a dynamically linked binary.

## Language changes

Keep [the language reference](language.md) in sync with syntax changes.

- Register portable top-level `examples/*.scry` in `EXAMPLES` in [runtime/tests.rs](../src/runtime/tests.rs). The parser test checks the list and the ignored root test loads every entry. [Tool ports](../examples/tools/README.md) have target-specific requirements and live in `TOOLS` in the same file. The ignored `tool_examples_attach` test checks and attaches them where prerequisites are available. Use `just vm-test ubuntu-26 tool_examples_attach --nocapture` to see skips.
