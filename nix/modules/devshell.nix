# The dev shell: the Rust toolchain from rust-flake, the pre-commit hooks, and
# everything the checks, VM tests and integration tests use, so CI can run
# them through `nix develop -c`.
{
  perSystem =
    {
      config,
      self',
      pkgs,
      lib,
      ...
    }:
    {
      devShells.default = pkgs.mkShell {
        name = "scry";
        inputsFrom = [
          self'.devShells.rust
          config.pre-commit.devShell
        ];
        packages =
          with pkgs;
          [
            just
            jq
            # `just coverage`. The toolchain's llvm-tools-preview provides the
            # matching llvm-cov and llvm-profdata.
            cargo-llvm-cov
            # The test VMs (`just vm-*`, `just itest`) and remote mode over SSH.
            lima
            qemu
            openssh
            # script and setsid, for the remote integration tests.
            util-linux
            # For the grammar in editors/tree-sitter-scry.
            tree-sitter
            nodejs
            # llvm and bpftools are development dependencies only!!!
            llvm
            bpftools
          ]
          # `just kani`: Kani is development only too.
          ++ lib.optional (self'.packages ? kani) self'.packages.kani;
      };
    };
}
