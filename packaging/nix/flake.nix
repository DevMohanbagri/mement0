{
  description = "Mement0 — Déjà Vu Undo & Safety Layer for the Linux Terminal";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = forAllSystems (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "mement0";
          version = "0.1.0";
          src = ../..;
          cargoLock.lockFile = ../../Cargo.lock;
          buildAndTestSubdir = "crates/mement0-cli";
          postInstall = ''
            for link in whatif undo redo recall; do
              ln -s $out/bin/mement0 $out/bin/$link
            done
          '';
        };
      });
    };
}
