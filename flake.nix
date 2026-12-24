{
  description = "creeprs: a bpftrace-like dynamic tracer for Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      creeprs =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "creeprs";
          version = "0.1.0";
          src = pkgs.lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          # Tests must pass without root. Privileged tests are #[ignore]d.
          doCheck = true;
          meta.license = pkgs.lib.licenses.mpl20;
        };

      # The unit test binary, linked statically so it runs in the test VMs.
      # `buildPkgs` runs jq; `static` is the static package set to build for.
      staticTests =
        buildPkgs: static:
        let
          target = static.stdenv.hostPlatform.rust.rustcTarget;
        in
        (creeprs static).overrideAttrs (old: {
          pname = "creeprs-static-tests";
          nativeBuildInputs = old.nativeBuildInputs ++ [ buildPkgs.jq ];
          doCheck = false;
          buildPhase = ''
            runHook preBuild
            cargo test --lib --release --offline --no-run --target ${target} \
              --message-format=json > build.json
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            mkdir -p $out/bin
            cp "$(jq -r 'select(.profile.test == true) | .executable' build.json)" \
              $out/bin/creeprs-tests
            runHook postInstall
          '';
        });
    in
    {
      packages = forAllSystems (pkgs: {
        default = creeprs pkgs;
        # pkgsStatic builds against musl and links statically.
        static = creeprs pkgs.pkgsStatic;
        # Run the privileged tests with `just vm-test`.
        static-tests = staticTests pkgs pkgs.pkgsStatic;
      }
      // nixpkgs.lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") (
        let
          # Cross-compiled for the arm64 test VM. Only the cross rustc is
          # built locally; the aarch64 C toolchain comes from the cache.
          aarch64 = pkgs.pkgsCross.aarch64-multiplatform-musl.pkgsStatic;
        in
        {
          static-aarch64 = creeprs aarch64;
          static-tests-aarch64 = staticTests pkgs aarch64;
        }
      ));

      checks = forAllSystems (pkgs: {
        build = creeprs pkgs;
        clippy = (creeprs pkgs).overrideAttrs (old: {
          pname = "creeprs-clippy";
          nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
          buildPhase = "cargo clippy --all-targets --offline -- -D warnings";
          installPhase = "touch $out";
          doCheck = false;
        });
        fmt =
          pkgs.runCommand "creeprs-fmt"
            {
              nativeBuildInputs = [
                pkgs.cargo
                pkgs.rustfmt
              ];
            }
            ''
              cd ${pkgs.lib.cleanSource ./.}
              cargo fmt --check
              touch $out
            '';
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            just
            # The VM integration tests in tests/integration are nushell.
            nushell
            # llvm and bpftools are development dependencies only!!!
            llvm
            bpftools
          ];
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
