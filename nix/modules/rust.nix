# The crate, built with crane by rust-flake: the native package (which runs
# `cargo test`), clippy and docs, and the static musl builds for release and
# for the root tests in the VMs.
{ inputs, ... }:
{
  imports = [
    inputs.rust-flake.flakeModules.default
    inputs.rust-flake.flakeModules.nixpkgs
  ];
  perSystem =
    {
      config,
      self',
      pkgs,
      lib,
      ...
    }:
    let
      craneLib = config.rust-project.crane-lib;

      # Cargo's sources plus the files the tests read with include_str!. The
      # integration tests are included so the checks compile them; they need
      # a VM, so they are #[ignore]d.
      src = lib.fileset.toSource {
        root = ../..;
        fileset = lib.fileset.unions [
          ../../Cargo.toml
          ../../Cargo.lock
          ../../src
          ../../tests
          ../../examples
        ];
      };

      commonArgs = {
        inherit src;
        pname = "scry";
        strictDeps = true;
      };

      # A fully static build for a musl target. Native musl links with the
      # stdenv's cc and Rust's own crt objects and libc; another architecture
      # needs that architecture's linker.
      static =
        target:
        let
          native = target == pkgs.stdenv.hostPlatform.rust.rustcTarget;
          cross =
            {
              "aarch64-unknown-linux-musl" = pkgs.pkgsCross.aarch64-multiplatform-musl;
              "x86_64-unknown-linux-musl" = pkgs.pkgsCross.musl64;
            }
            .${target};
          envTarget = lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] target);
          args =
            commonArgs
            // {
              CARGO_BUILD_TARGET = target;
              CARGO_BUILD_RUSTFLAGS = "-C target-feature=+crt-static";
              # The native package runs the tests; these may be for another
              # architecture.
              doCheck = false;
            }
            // lib.optionalAttrs (!native) {
              "CARGO_TARGET_${envTarget}_LINKER" = "${cross.stdenv.cc}/bin/${cross.stdenv.cc.targetPrefix}cc";
            };
          cargoArtifacts = craneLib.buildDepsOnly args;
          # The release binary uses Cargo.toml's dist profile; the tests stay
          # on release, which builds faster.
          distArgs = args // {
            CARGO_PROFILE = "dist";
          };
        in
        {
          package = craneLib.buildPackage (distArgs // { cargoArtifacts = craneLib.buildDepsOnly distArgs; });

          # The unit test binary, to run the #[ignore] root tests in a VM
          # with `just vm-test`.
          tests = craneLib.mkCargoDerivation (
            args
            // {
              inherit cargoArtifacts;
              pname = "scry-static-tests";
              nativeBuildInputs = [ pkgs.jq ];
              buildPhaseCargoCommand = ''
                cargo test --lib --release --locked --no-run --message-format=json > build.json
              '';
              installPhaseCommand = ''
                mkdir -p $out/bin
                cp "$(jq -r 'select(.profile.test == true) | .executable' build.json)" \
                  $out/bin/scry-tests
              '';
            }
          );
        };

      host = static "${pkgs.stdenv.hostPlatform.parsed.cpu.name}-unknown-linux-musl";
      aarch64 = static "aarch64-unknown-linux-musl";

      # A scry for this machine, with the build for hosts of the other
      # architecture next to it, where it looks for it (see
      # src/remote/binaries.rs). Both are copies, since scry looks in the
      # directory that links to it lead to.
      other = if pkgs.stdenv.hostPlatform.isx86_64 then "aarch64" else "x86_64";
      otherPackage = (static "${other}-unknown-linux-musl").package;
      multiarch = pkgs.runCommand "scry-multiarch" { } ''
        mkdir -p $out/bin
        cp ${host.package}/bin/scry $out/bin/scry
        cp ${otherPackage}/bin/scry $out/bin/scry-${other}
      '';
    in
    {
      rust-project = {
        inherit src;
        # rust-flake's default replaces the file's components; keep them all.
        toolchain = pkgs.rust-bin.fromRustupToolchainFile ../../rust-toolchain.toml;
        crates.scrytrace.crane.args = {
          # Tests must pass without root. Privileged tests are #[ignore]d.
          doCheck = true;
          meta.license = lib.licenses.mpl20;
        };
      };

      packages = {
        default = self'.packages.scrytrace;
        static = host.package;
        static-tests = host.tests;
        static-multiarch = multiarch;

        # Unprivileged test coverage as lcov, for CI. `just coverage` is the
        # local equivalent.
        coverage = craneLib.cargoLlvmCov (
          commonArgs
          // {
            cargoArtifacts = craneLib.buildDepsOnly commonArgs;
            cargoLlvmCovExtraArgs = "--lcov --output-path $out";
          }
        );
      }
      # Cross-built for the arm64 test VM.
      // lib.optionalAttrs (pkgs.stdenv.hostPlatform.isx86_64) {
        static-aarch64 = aarch64.package;
        static-tests-aarch64 = aarch64.tests;
      };

      checks = {
        build = self'.packages.default;
        doc = self'.packages.scrytrace-doc;
        static = self'.packages.static;
      };
    };
}
