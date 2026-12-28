# Kani, the model checker that runs the proofs behind #[cfg(kani)] (`just
# kani`). Development only, like llvm and bpftools: none of it reaches the
# product.
#
# nixpkgs doesn't package Kani, so this unpacks its release bundle, links the
# prebuilt binaries against the nix store, and gives it the Rust toolchain it
# was built with, from rust-overlay, where `cargo kani setup` would have
# installed one with rustup. Kani finds its toolchain at `toolchain` and its
# libraries at `lib`, beside its `bin`. The wrappers do what the
# `kani-verifier` crate's launcher does: put the bundle's `bin` on PATH and
# run `kani-driver` under the name it was called by.
#
# x86_64 only for now: the arm64 bundle needs its own hash, and testing.
{
  perSystem =
    {
      pkgs,
      lib,
      system,
      ...
    }:
    lib.optionalAttrs (system == "x86_64-linux") (
      let
        version = "0.69.0";
        # The bundle's rust-toolchain-version says beta-2026-12-22.
        toolchain = pkgs.rust-bin.beta."2026-12-22".minimal;
        kani = pkgs.stdenv.mkDerivation {
          pname = "kani";
          inherit version;
          src = pkgs.fetchurl {
            url = "https://github.com/model-checking/kani/releases/download/kani-${version}/kani-${version}-x86_64-unknown-linux-gnu.tar.gz";
            hash = "sha256-HhCF6nhMFTAnvAFgs3/FMO++utMXURWPKoBjaE3iPjU=";
          };
          nativeBuildInputs = [
            pkgs.autoPatchelfHook
            pkgs.makeWrapper
          ];
          # libstdc++ for CBMC, and the toolchain's librustc_driver for
          # kani-compiler.
          buildInputs = [
            pkgs.stdenv.cc.cc.lib
            pkgs.zlib
            toolchain
          ];
          dontConfigure = true;
          dontBuild = true;
          dontStrip = true;
          installPhase = ''
            runHook preInstall
            if [ "$(cat rust-toolchain-version)" != "beta-2026-12-22-x86_64-unknown-linux-gnu" ]; then
              echo "the bundle wants toolchain $(cat rust-toolchain-version)" >&2
              exit 1
            fi
            base=$out/lib/kani-${version}
            mkdir -p $base $out/bin
            cp -r . $base
            ln -s ${toolchain} $base/toolchain
            for name in kani cargo-kani; do
              makeWrapper $base/bin/kani-driver $out/bin/$name \
                --argv0 $name \
                --prefix PATH : $base/bin \
                --unset LD_LIBRARY_PATH
            done
            runHook postInstall
          '';
          meta = {
            description = "Kani Rust verifier, from its release bundle";
            homepage = "https://github.com/model-checking/kani";
            license = with lib.licenses; [
              asl20
              mit
            ];
            platforms = [ "x86_64-linux" ];
          };
        };
      in
      {
        packages.kani = kani;
      }
    );
}
