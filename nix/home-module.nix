# praxis as a home-manager module: installs praxis and sets the environment it reads. Install and configure only: no daemon, no
# launchd or systemd unit, no activation step, no secrets.
#
# Each setting is one variable praxis reads today (src/main.rs, src/name.rs, src/chitin.rs). null, the default, leaves the
# variable unset, so praxis uses its own built-in default, named in each description.
#
# The variables go into a wrapper around bin/praxis (symlinkJoin + makeWrapper), not home.sessionVariables: jobs, launchd agents,
# ssh forced commands and seats do not read a login shell's session variables, so only a wrapper reaches every caller. The wrapper
# uses --set-default, so a caller can still override one for a single run (a throwaway PRAXIS_STATE, say).
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.programs.praxis;
  inherit (lib) mkOption types;

  setting = { var, builtin, example }: mkOption {
    type = types.nullOr types.str;
    default = null;
    inherit example;
    description = "Sets ${var}. null: unset, and praxis uses ${builtin}.";
  };

  env = lib.filterAttrs (_: v: v != null) {
    PRAXIS_STATE = cfg.stateDir;
    PRAXIS_JOB_NAME_SPEC = cfg.jobNameSpec;
    PRAXIS_CHITIN_JOBS = cfg.chitinJobsDir;
    PRAXIS_NODE = cfg.node;
    PRAXIS_OP_VAULT = cfg.opVault;
    PRAXIS_NO_SECRETS = if cfg.noSecrets then "1" else null;
    PRAXIS_INTERPRETER = cfg.interpreter;
    FACTO_URL = cfg.factoUrl;
  } // lib.mapAttrs' (name: path: lib.nameValuePair "PRAXIS_${lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] name)}" (toString path)) cfg.tools;

  wrapped =
    if env == { } then cfg.package
    else pkgs.symlinkJoin {
      name = "praxis-configured";
      paths = [ cfg.package ];
      nativeBuildInputs = [ pkgs.makeWrapper ];
      postBuild = ''
        wrapProgram $out/bin/praxis ${lib.concatStringsSep " " (lib.mapAttrsToList (k: v: "--set-default ${k} ${lib.escapeShellArg v}") env)}
      '';
      meta.mainProgram = "praxis";
    };
in
{
  options.programs.praxis = {
    enable = lib.mkEnableOption "praxis, the runner for jobs agents prepare for Bobby";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.praxis;
      defaultText = lib.literalExpression "praxis.packages.\${pkgs.stdenv.hostPlatform.system}.praxis";
      description = "The praxis package to install.";
    };

    stateDir = setting { var = "PRAXIS_STATE"; builtin = "~/.local/state/praxis (the journal, events.jsonl)"; example = "/Users/me/.local/state/praxis"; };
    jobNameSpec = setting { var = "PRAXIS_JOB_NAME_SPEC"; builtin = "~/.local/state/fleet-decisions/job-name.spec.json (the shared fleet:job-name/1 spec)"; example = "/etc/fleet/job-name.spec.json"; };
    chitinJobsDir = setting { var = "PRAXIS_CHITIN_JOBS"; builtin = "~/.local/state/chitin/jobs"; example = "/Users/me/.local/state/chitin/jobs"; };
    node = setting { var = "PRAXIS_NODE"; builtin = "\"unannounced\" for run, and node-serve refuses to start"; example = "phobos"; };
    opVault = setting { var = "PRAXIS_OP_VAULT"; builtin = "the 1Password vault \"Praxis\""; example = "Praxis"; };
    interpreter = setting { var = "PRAXIS_INTERPRETER"; builtin = "/bin/bash"; example = "/bin/bash"; };
    factoUrl = setting { var = "FACTO_URL"; builtin = "http://127.0.0.1:8877 for praxis sync (its --facto flag still wins)"; example = "http://127.0.0.1:8877"; };

    noSecrets = mkOption {
      type = types.bool;
      default = false;
      description = "Sets PRAXIS_NO_SECRETS=1: this node has no secret source, and every job that names a secret is refused. false: unset, and secrets are read with the 1Password CLI.";
    };

    tools = mkOption {
      type = types.attrsOf types.path;
      default = { };
      example = lib.literalExpression "{ chitin = \"\${chitin}/bin/chitin\"; op = lib.getExe pkgs._1password-cli; }";
      description = "Paths of the tools praxis calls, by name (chitin, op, ssh, limactl). Each sets PRAXIS_<NAME>; an unnamed tool is searched for in praxis's fixed tool dirs, never the caller's PATH.";
    };

    environment = mkOption {
      type = types.attrsOf types.str;
      readOnly = true;
      description = "The variables the wrapper sets, derived from the settings above.";
    };

    finalPackage = mkOption {
      type = types.package;
      readOnly = true;
      description = "The installed package: `package`, wrapped with `environment` when any setting is given.";
    };
  };

  config = lib.mkMerge [
    { programs.praxis = { environment = env; finalPackage = wrapped; }; }
    (lib.mkIf cfg.enable { home.packages = [ wrapped ]; })
  ];
}
