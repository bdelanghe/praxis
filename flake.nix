{
  description = "praxis: runs the jobs agents prepare for Bobby (signed, contained, recorded in facto); replaces fleet-run";

  inputs.nixpkgs.url = "https://flakehub.com/f/NixOS/nixpkgs/0";
  # crane (as bdelanghe/cake and chitin): the dependencies are their own derivation (buildDepsOnly), keyed on Cargo.toml and
  # Cargo.lock only, so a source change recompiles praxis alone. The tests are a separate cargo-nextest derivation on the same deps.
  inputs.crane.url = "github:ipetkov/crane/v0.24.0";

  outputs = { self, nixpkgs, crane }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: nixpkgs.legacyPackages.${system};
      build = system:
        let
          pkgs = pkgsFor system;
          craneLib = crane.mkLib pkgs;
          # The crate and its tests; not the Nix module, the workflows or this file (editing them rebuilds nothing).
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.difference (pkgs.lib.fileset.gitTracked ./.)
              (pkgs.lib.fileset.unions [ ./nix ./flake.nix ./flake.lock ./.github ]);
          };
          common = { pname = "praxis"; version = "0.1.0"; inherit src; strictDeps = true; };
          deps = craneLib.buildDepsOnly common;
          depsDev = craneLib.buildDepsOnly (common // { CARGO_PROFILE = "dev"; CARGO_PROFILE_DEV_DEBUG = "0"; });
        in
        {
          praxis = craneLib.buildPackage (common // { cargoArtifacts = deps; doCheck = false; meta.mainProgram = "praxis"; });
          # Tests run fake chitin/facto and real /bin/sh children, as a nix build user.
          nextest = craneLib.cargoNextest (common // {
            cargoArtifacts = depsDev;
            CARGO_PROFILE = "dev";
            CARGO_PROFILE_DEV_DEBUG = "0";
            nativeBuildInputs = [ pkgs.bash pkgs.coreutils ];
          });
        };
    in
    {
      packages = forAllSystems (system: rec {
        praxis = (build system).praxis;
        default = praxis;
      });

      # Installs praxis and sets the variables it reads (nix/home-module.nix). No daemon, unit, activation or secrets.
      homeManagerModules.default = import ./nix/home-module.nix { inherit self; };
      homeModules.default = self.homeManagerModules.default;

      # `nix flake check` builds the package, runs the tests (cargo-nextest, its own derivation), and checks the module.
      checks = forAllSystems (system: {
        praxis = self.packages.${system}.praxis;
        praxis-nextest = (build system).nextest;
        module = import ./nix/module-check.nix { inherit self system; pkgs = pkgsFor system; };
      });

      devShells = forAllSystems (system:
        let pkgs = pkgsFor system; in {
          default = pkgs.mkShell {
            packages = with pkgs; [ cargo rustc rustfmt clippy rust-analyzer cargo-nextest ];
          };
        });
    };
}
