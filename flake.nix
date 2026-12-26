{
  description = "scry: a bpftrace-like dynamic tracer for Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      scry =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "scry";
          version = "0.0.1";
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
        (scry static).overrideAttrs (old: {
          pname = "scry-static-tests";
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
              $out/bin/scry-tests
            runHook postInstall
          '';
        });
    in
    {
      packages = forAllSystems (pkgs: {
        default = scry pkgs;
        # pkgsStatic builds against musl and links statically.
        static = scry pkgs.pkgsStatic;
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
          static-aarch64 = scry aarch64;
          static-tests-aarch64 = staticTests pkgs aarch64;
        }
      ));

      checks = forAllSystems (pkgs: {
        build = scry pkgs;
        clippy = (scry pkgs).overrideAttrs (old: {
          pname = "scry-clippy";
          nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
          buildPhase = "cargo clippy --all-targets --offline -- -D warnings";
          installPhase = "touch $out";
          doCheck = false;
        });
        fmt =
          pkgs.runCommand "scry-fmt"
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
        # The tree-sitter grammar: the committed parser matches grammar.js,
        # its tests pass, and it parses every example without an error.
        tree-sitter =
          pkgs.runCommandCC "scry-tree-sitter"
            {
              nativeBuildInputs = [
                pkgs.tree-sitter
                pkgs.nodejs
              ];
            }
            ''
              export HOME=$TMPDIR
              cp -r ${./editors/tree-sitter-scry} grammar
              chmod -R u+w grammar
              cd grammar
              tree-sitter generate
              for file in parser.c grammar.json node-types.json; do
                if ! cmp -s src/$file ${./editors/tree-sitter-scry/src}/$file; then
                  echo "src/$file is out of date: run tree-sitter generate" >&2
                  exit 1
                fi
              done
              tree-sitter test
              tree-sitter parse --quiet ${./examples}/*.scry ${./examples}/tools/*.scry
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
            # For the grammar in editors/tree-sitter-scry.
            tree-sitter
            nodejs
            # llvm and bpftools are development dependencies only!!!
            llvm
            bpftools
            # Coverage for `just coverage`.
            cargo-llvm-cov
          ];
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
          # cargo-llvm-cov needs the LLVM that rustc was built with to read its
          # profiles, which may be newer than the `llvm` above.
          LLVM_COV = "${pkgs.rustc.llvmPackages.llvm}/bin/llvm-cov";
          LLVM_PROFDATA = "${pkgs.rustc.llvmPackages.llvm}/bin/llvm-profdata";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
