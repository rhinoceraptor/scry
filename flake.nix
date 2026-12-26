{
  description = "scry: a bpftrace-like dynamic tracer for Linux";

  # Laid out after https://github.com/srid/rust-nix-template: each part of the
  # flake is a flake-parts module in nix/modules.
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    flake-parts.inputs.nixpkgs-lib.follows = "nixpkgs";
    # crane and rust-overlay, with the toolchain from rust-toolchain.toml.
    rust-flake.url = "github:juspay/rust-flake";
    rust-flake.inputs.nixpkgs.follows = "nixpkgs";
    rust-flake.inputs.rust-overlay.follows = "rust-overlay";
    rust-flake.inputs.crane.follows = "crane";
    # Our own, so `nix flake update` brings new toolchains.
    rust-overlay.url = "github:oxalica/rust-overlay";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
    crane.url = "github:ipetkov/crane";
    git-hooks.url = "github:cachix/git-hooks.nix";
    git-hooks.flake = false;
  };

  outputs =
    inputs:
    inputs.flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      imports = map (name: ./nix/modules/${name}) (builtins.attrNames (builtins.readDir ./nix/modules));
    };
}
