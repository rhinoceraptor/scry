# Formatting hooks, installed into .git/hooks by the dev shell and run on
# every file by `nix flake check`.
{ inputs, ... }:
{
  imports = [ (inputs.git-hooks + /flake-module.nix) ];
  perSystem =
    { config, pkgs, ... }:
    {
      pre-commit.settings.hooks = {
        nixfmt.enable = true;
        rustfmt = {
          enable = true;
          packageOverrides = {
            cargo = config.rust-project.toolchain;
            rustfmt = config.rust-project.toolchain;
          };
        };
      };
      formatter = pkgs.nixfmt;
    };
}
