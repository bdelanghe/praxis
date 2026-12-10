{
  description = "praxis: runs the jobs agents prepare for Bobby (signed, contained, recorded in facto); replaces fleet-run";

  inputs.nixpkgs.url = "https://flakehub.com/f/NixOS/nixpkgs/0";

  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: nixpkgs.legacyPackages.${system};
    in
    {
      packages = forAllSystems (system:
        let pkgs = pkgsFor system; in rec {
          praxis = pkgs.rustPlatform.buildRustPackage {
            pname = "praxis";
            version = "0.1.0";
            src = pkgs.lib.cleanSource ./.;
            cargoLock.lockFile = ./Cargo.lock;
            # Tests run fake chitin/facto and real /bin/sh children.
            nativeCheckInputs = [ pkgs.bash pkgs.coreutils ];
            meta.mainProgram = "praxis";
          };
          default = praxis;
        });

      # Installs praxis and sets the variables it reads (nix/home-module.nix). No daemon, unit, activation or secrets.
      homeManagerModules.default = import ./nix/home-module.nix { inherit self; };
      homeModules.default = self.homeManagerModules.default;

      # `nix flake check` builds the package, which runs `cargo test` in the nix build user, and checks the module.
      checks = forAllSystems (system: {
        praxis = self.packages.${system}.praxis;
        module = import ./nix/module-check.nix { inherit self system; pkgs = pkgsFor system; };
      });

      devShells = forAllSystems (system:
        let pkgs = pkgsFor system; in {
          default = pkgs.mkShell {
            packages = with pkgs; [ cargo rustc rustfmt clippy rust-analyzer ];
          };
        });
    };
}
