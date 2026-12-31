# Tracing hosts of another architecture

Status: two designs work, each on its own branch. Neither is merged.
This page says what they are, and how to choose. Once one is chosen, its
decisions move to [architecture](architecture.md) and [remote mode](remote.md),
and this page goes away.

## The problem

Remote mode sends a copy of the running binary to the host. An x86_64 laptop
therefore can't trace an aarch64 server, or the reverse, and the preflight
refuses: "only the same architecture is supported for now".

Everything after that already works:

- The agent compiles the script on the host. Register offsets, instruction
  lengths, BTF, tracefs and page size are therefore always the host's own.
- Values that depend on the architecture, such as syscall names and symbols,
  are turned into text by the agent, not by the local side.
- The protocol is postcard over little-endian frames, with no `usize` layouts
  or raw structs. Both architectures are 64-bit and little-endian.
- The bootstrap is Python or `sh`, and only counts bytes.

So the whole question is **where the local side gets a scry built for the
host's architecture**.

## What any answer must do

1. Work during an incident: no build step, and no dependence on a network
   other than the SSH connection.
2. Keep the hard constraints: static, pure Rust, nothing left on the host.
3. Send only what the host needs. Sending is most of the time a remote run
   takes to start on a slow link.
4. Send the same version. Both sides check this in their hello, but a version
   that is the same for two different builds (as during development) isn't
   noticed.
5. Handle several hosts of different architectures in one run.
6. Leave plain `cargo build` working, with only its own architecture.
7. Say clearly what to do when there is no build for the host.

## Shared groundwork

Both designs need the same change, on the branch `multiarch-base`:

- The binary is chosen for each host after its preflight, by `uname -m`,
  instead of once for all hosts. Hosts with the same architecture share one
  copy in memory.
- Before sending, scry checks that the file is an ELF for that architecture and
  is static.

On each design's own branch, the remote integration tests also run against a VM
of another architecture.

## Design A: one binary that carries the other build

Branch `multiarch-embedded`.

The release file is two complete static ELF files, one after the other:

```
cat scry-x86_64 scry-aarch64 > scry        # for x86_64 machines
cat scry-aarch64 scry-x86_64 > scry        # for aarch64 machines
```

The kernel runs the first and ignores what follows it. An ELF file's headers say
where it ends, so scry can find the second without a marker, an index or a
format of our own. When it sends itself, it sends only the part for the host, so
a remote run sends no more than it does today.

- For: still one file to install, copy and approve. The two builds can't get
  separated or come from different versions. Works offline.
- Against: the download is nearly twice as large, whether or not the user ever
  needs the other build. `strip`, and tools that rewrite an ELF file, silently
  drop the second part. A security scanner may question a file with an
  executable after its end.

Joining the files after the build is simpler than `include_bytes!`. That would
need the other build to exist before cargo starts, a build script or feature to
find it, and a way to stop each build from containing the other. It would also
put the embedded copy inside the part sent to a host of the same architecture.

## Design B: a separate file for each architecture

Branch `multiarch-files`.

scry looks for the other build on disk, and sends that file:

1. `scry-ARCH`, such as `scry-aarch64`, in the directory of the running binary
2. `$XDG_DATA_HOME/scry/agents/VERSION/scry-ARCH` (or under `~/.local/share`)

The file is run as root on the host, so scry refuses one that somebody other than
the user or root owns, or that others can write to.

- For: the main binary stays small, and only those who need the other build get
  it. Nothing unusual about the files: they are the normal release binaries, and
  can be checksummed, signed and stripped. A third architecture costs nothing to
  those who don't use it.
- Against: it bends "scry ships as one static binary". The file can be missing
  just when it's needed, or left behind by an upgrade. Finding it adds places to
  look, and checks on who owns it.

Downloading a missing file could be added to this later. It isn't tried now:
there are no published releases to download, it needs a network during an
incident, and HTTPS needs either a crate that links C or assembly, or running
`curl`. Running a downloaded file as root would also need signatures.

## Ruled out

| Idea | Why not |
|---|---|
| Compile locally for the host, and send only bytecode | Something must still load it, attach it and read its maps there, so a binary for the host is needed anyway. It would also mean fetching the host's BTF, tracefs formats and ELF symbols, and reverses the decision to compile on the traced machine |
| Drive `bpf(2)` from Python on the host | Python is optional on hosts, and this would be a second runtime to keep safe |
| Run the wrong build under `qemu-user` | It would have to be installed on the host, and it doesn't support `bpf(2)` |
| Build on the host | Needs a toolchain on production machines |
| Download on the host | Production hosts often have no way out to the internet, and scry promises that its bytes only come over SSH |
| One ELF file that runs on both | Linux has no fat binaries. A shell script that picks a build would have to unpack it to disk |

## How they will be compared

- Size of the download and of what is sent to a host
- Lines of product code, and new failure modes
- The remote integration suite, from x86_64 against the `ubuntu-26-arm64` VM
- What the user sees when there is no build for the host

## Results

Measured on 2026-12-30, from an x86_64 machine.

| | A: one file | B: separate files |
|---|---|---|
| To install | `scry`, 6.5 MiB | `scry`, 3.6 MiB, and `scry-aarch64`, 3.0 MiB |
| Sent to an aarch64 host | 3.0 MiB | 3.0 MiB |
| Sent to an x86_64 host | 3.5 MiB | 3.5 MiB |
| `check` on the arm64 VM, 5 runs | 0.95 to 1.25s | 0.96 to 1.30s |
| Lines added in `src` and `nix`, with unit tests | about 150 | about 180 |
| Remote suite, `ubuntu-26-arm64` | 29 of 29 | 29 of 29 |
| Remote suite, `ubuntu-26` | 29 of 29 | 29 of 29 |

A run on two hosts of different architectures was only tested with a stand-in for
`ssh`, which checked that each was sent the right build. Tracing from an aarch64
machine to an x86_64 host isn't tested, since that needs an aarch64 machine.

What the user sees when something is wrong:

| | A | B |
|---|---|---|
| No build for the host | Says to use the release with both | Names the file and the places it looked |
| The file went through `strip` | The other build is gone, with the same message as above. Hosts of the same architecture still work | Nothing changes |
| The download was cut short | Refuses every host | Refuses only hosts that need the damaged file |
| `scry` is copied somewhere alone | Still works | The other build isn't found |
| Only one file is upgraded | Can't happen | Fails after sending, when the versions differ. If they don't, as during development, the failure may be confusing |

## Recommendation

Design A. The two cost the same to run and about the same to maintain, so what
matters is how each fails. A's extra 3 MiB is paid once, at download. B's failure
is a missing or old file, found out during an incident. A also keeps the promise
that scry is one static binary, which B would need to change.

B is better if most users never trace another architecture and the size of the
download matters, or if a third architecture is added. The two can also be
combined later: B's lookup could be the fallback for a plain build.
