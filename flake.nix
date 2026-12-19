{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixpkgs-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    crane.url = "github:ipetkov/crane";
    treefmt-nix.url = "github:numtide/treefmt-nix";
  };

  outputs = inputs @ {
    crane,
    flake-parts,
    ...
  }:
    flake-parts.lib.mkFlake {inherit inputs;} {
      imports = [./treefmt.nix];
      systems = [
        "aarch64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];

      perSystem = {
        pkgs,
        lib,
        system,
        ...
      }: let
        # The flake package is the published release binary (see
        # nix/package.nix), versioned by Cargo.toml; the crane builds
        # below remain for checks and the devShell.
        version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;

        craneLib = crane.mkLib pkgs;

        commonArgs = let
          # Only keeps xml files
          fixturesFilter = path: _type: builtins.match ".*/tests/fixtures/.*" path != null;
          fixturesOrCargo = path: type:
            (fixturesFilter path type) || (craneLib.filterCargoSources path type);
        in {
          src = lib.cleanSourceWith {
            src = ./.; # The original, unfiltered source
            filter = fixturesOrCargo;
            name = "source"; # Be reproducible, regardless of the directory name
          };

          strictDeps = true;
        };

        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
      in rec {
        packages.default = pkgs.callPackage ./nix/package.nix {inherit version;};

        checks = {
          clippy = craneLib.cargoClippy (
            commonArgs
            // {
              inherit cargoArtifacts;
            }
          );

          nextest = craneLib.cargoNextest (
            commonArgs
            // {
              inherit cargoArtifacts;
              partitions = 1;
              partitionType = "count";
              cargoNextestPartitionsExtraArgs = "--no-tests=pass";
            }
          );
        };

        devShells.default = craneLib.devShell {
          # Inherit inputs from checks.
          inherit checks;

          # Extra inputs can be added here; cargo and rustc are provided by default.
          packages = [
            pkgs.cargo-dist
          ];
        };
      };
    };
}
