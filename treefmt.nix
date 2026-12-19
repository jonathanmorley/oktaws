# See available programs from https://github.com/numtide/treefmt-nix/tree/main/programs
{inputs, ...}: {
  imports = [inputs.treefmt-nix.flakeModule];
  perSystem = {
    pkgs,
    lib,
    ...
  }: {
    treefmt = {
      settings.on-unmatched = "fatal"; # Ensure 100% coverage
      settings.global.excludes = lib.mkAfter [
        ".editorconfig"
        ".github/workflows/release.yml"
      ];
      programs.actionlint.enable = true; # github action linter
      programs.alejandra.enable = true; # nix
      programs.jsonfmt.enable = true; # json
      programs.mdformat.enable = true; # markdown
      programs.shfmt.enable = true; # shell
      programs.shellcheck.enable = true; # shell
      programs.rustfmt = {
        enable = true; # rust
        edition =
          (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.edition;
      };
      programs.taplo.enable = true; # toml
      programs.xmllint.enable = true; # xml
    };
  };
}
