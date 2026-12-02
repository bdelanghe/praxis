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

      # The runner as a home-manager service: `praxis runner`, with chitin's doorbell for the sign-me notification.
      # A plain launchd agent by default; a host with a process supervisor (home's Bounded Services) sets
      # `launchd = false` and runs `config.services.praxis.runner.argv` itself.
      homeManagerModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.praxis;
          state = "${config.xdg.stateHome}/praxis";
          env = {
            HOME = config.home.homeDirectory;
            PRAXIS_STATE = state;
            PRAXIS_NODE = cfg.node;
            # The sign-me doorbell is `chitin notify` as praxis's own seat (PRAXIS_NOTIFIER unset: chitin from the tool dirs).
            # That seat must be declared with a key; a host declares it next to this service.
            PRAXIS_CHITIN_TITLE = cfg.seat;
            CHITIN_STATE_DIR = "${config.xdg.stateHome}/chitin";
            XDG_CONFIG_HOME = config.xdg.configHome;
          } // lib.optionalAttrs (cfg.chitin != null) { PRAXIS_CHITIN = cfg.chitin; };
        in
        {
          options.services.praxis = {
            enable = lib.mkEnableOption "praxis on PATH and its runner (notify to sign, run once signed)";
            package = lib.mkOption { type = lib.types.package; default = self.packages.${pkgs.system}.praxis; };
            node = lib.mkOption { type = lib.types.str; description = "This machine's node id (the tailnet name), recorded on every run."; };
            chitin = lib.mkOption { type = lib.types.nullOr lib.types.str; default = null; description = "Absolute path to chitin; null searches praxis's fixed tool dirs."; };
            seat = lib.mkOption { type = lib.types.str; default = "praxis"; description = "praxis's chitin seat: sender of the sign-me doorbell and of run reports. Must be declared with a key."; };
            launchd = lib.mkOption { type = lib.types.bool; default = true; description = "Run the runner as its own launchd agent."; };
            runner.argv = lib.mkOption { type = lib.types.listOf lib.types.str; readOnly = true; default = [ "${cfg.package}/bin/praxis" "runner" ]; };
            runner.env = lib.mkOption { type = lib.types.attrsOf lib.types.str; readOnly = true; default = env; };
          };
          config = lib.mkIf cfg.enable {
            home.packages = [ cfg.package ];
            home.activation.praxisState = lib.hm.dag.entryAfter [ "writeBoundary" ] ''
              $DRY_RUN_CMD mkdir -p ${lib.escapeShellArg state}
            '';
            launchd.agents.praxis-runner = lib.mkIf (cfg.launchd && pkgs.stdenv.isDarwin) {
              enable = true;
              config = {
                ProgramArguments = cfg.runner.argv;
                EnvironmentVariables = env;
                KeepAlive = true;
                ProcessType = "Background";
                StandardOutPath = "${state}/runner.log";
                StandardErrorPath = "${state}/runner.log";
              };
            };
          };
        };

      # `nix flake check` builds the package, which runs `cargo test` in the nix build user.
      checks = forAllSystems (system: { praxis = self.packages.${system}.praxis; });

      devShells = forAllSystems (system:
        let pkgs = pkgsFor system; in {
          default = pkgs.mkShell {
            packages = with pkgs; [ cargo rustc rustfmt clippy rust-analyzer ];
          };
        });
    };
}
