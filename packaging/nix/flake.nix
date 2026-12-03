{
  description = "Mement0 — Minority Report, Undo, Redo, Déjà Vu?";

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
            install -Dm644 crates/mement0-cli/shell/mement0.zsh $out/share/mement0/mement0.zsh
            install -Dm644 crates/mement0-cli/shell/mement0.bash $out/share/mement0/mement0.bash
            install -Dm644 crates/mement0-cli/shell/mement0.fish $out/share/mement0/mement0.fish
          '';
        };
      });
    };
}
