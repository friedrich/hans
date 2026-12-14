{
  description = "Hans - IP over ICMP";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      fenix,
    }:
    let
      inherit (nixpkgs) lib;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      version = (lib.importTOML ./Cargo.toml).package.version;
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          packages = self.packages.${pkgs.stdenv.hostPlatform.system};
        in
        {
          default = packages.hans;

          hans = pkgs.rustPlatform.buildRustPackage {
            pname = "hans";
            inherit version;

            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./src
              ];
            };

            cargoLock.lockFile = ./Cargo.lock;

            meta = {
              description = "Tunnel IPv4 through ICMP echo packets";
              homepage = "https://github.com/friedrich/hans";
              license = lib.licenses.mit;
              mainProgram = "hans";
              platforms = lib.platforms.linux ++ lib.platforms.darwin;
            };
          };
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.hans ];
          packages = [
            pkgs.clippy
            pkgs.rust-analyzer
            # Nightly, because rustfmt.toml uses unstable options.
            fenix.packages.${pkgs.stdenv.hostPlatform.system}.latest.rustfmt
          ];
        };
      });
    };
}
