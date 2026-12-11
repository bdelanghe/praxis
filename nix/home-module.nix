# praxis as a home-manager module: installs praxis and sets the environment it reads. No daemon, no activation step, no port, no
# secrets. The one unit it can add is serveStarts (macOS, off by default): a launchd agent that runs `praxis serve-starts` once each
# time chitin's jobs dir changes, so a job Bobby signed on his phone for a start on this node starts once his signature lands.
#
# Each setting is one variable praxis reads today (src/main.rs, src/name.rs, src/chitin.rs). null, the default, leaves the
# variable unset, so praxis uses its own built-in default, named in each description.
#
# The variables go into a wrapper around bin/praxis (symlinkJoin + makeWrapper), not home.sessionVariables: jobs, launchd agents,
# ssh forced commands and seats do not read a login shell's session variables, so only a wrapper reaches every caller. The wrapper
# uses --set-default, so a caller can still override one for a single run (a throwaway PRAXIS_STATE, say).
#
# nodeServe (Linux only) lets a box, a Planar one say, take jobs placed on it. node-serve is not a daemon: it is the command sshd
# forces for phobos's key, and it reads one request on stdin, answers and exits. So nodeServe adds nothing that runs; it only
# derives authorizedKeysLine, the one authorized_keys line for phobos's key, forcing the wrapped praxis (so node-serve gets
# PRAXIS_NODE) under `restrict`. The module never writes authorized_keys: the host's sshd or NixOS config installs the line.
# phobos, the control plane, is a Mac and its line is set up elsewhere, so nodeServe asserts it is not on Darwin.
{ self }:
{ config, lib, pkgs, options, ... }:
let
  cfg = config.programs.praxis;
  serve = cfg.nodeServe;
  keyDefined = options.programs.praxis.nodeServe.authorizedKey.isDefined;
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
    PRAXIS_SIGN_URL_BASE = cfg.signUrlBase;
    FACTO_URL = cfg.factoUrl;
  } // lib.mapAttrs' (name: path: lib.nameValuePair "PRAXIS_${lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] name)}" (toString path)) cfg.tools;

  starts = cfg.serveStarts;
  home = config.home.homeDirectory;
  jobsDir = if cfg.chitinJobsDir != null then cfg.chitinJobsDir else "${home}/.local/state/chitin/jobs";
  logDir = if cfg.stateDir != null then cfg.stateDir else "${home}/.local/state/praxis";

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
    signUrlBase = setting { var = "PRAXIS_SIGN_URL_BASE"; builtin = "no sign link (there is no default host)"; example = "https://phobos.tail556f5b.ts.net/approve"; };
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

    serveStarts = {
      enable = lib.mkEnableOption ''
        a launchd agent (macOS) that runs `praxis serve-starts` once each time chitin's jobs dir changes, and once at load. It starts
        only a job signed with `praxis-start: serve-starts on <node>` for this node, once; it never starts a job signed for a
        terminal start. Needs programs.praxis.node'';
    };

    nodeServe = {
      enable = lib.mkEnableOption "the authorized_keys line that lets phobos place jobs on this (Linux) box over ssh, forcing `praxis node-serve`";

      authorizedKey = mkOption {
        type = types.singleLineStr;
        example = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... phobos";
        description = "phobos's public key, as one authorized_keys key (type, base64, optional comment). No default: required when nodeServe is on.";
      };

      authorizedKeysLine = mkOption {
        type = types.nullOr types.str;
        readOnly = true;
        description = ''
          `command="<finalPackage>/bin/praxis node-serve",restrict <authorizedKey>` when nodeServe is on, else null. restrict turns off
          pty, port, agent and X11 forwarding, so the key can only run node-serve, which ignores the command the client sent.
          This module does not write authorized_keys: install the line with the host's sshd or NixOS config
          (users.users.<name>.openssh.authorizedKeys.keys, say).
        '';
      };
    };
  };

  config = lib.mkMerge [
    {
      programs.praxis = {
        environment = env;
        finalPackage = wrapped;
        nodeServe.authorizedKeysLine =
          if serve.enable && keyDefined then ''command="${wrapped}/bin/praxis node-serve",restrict ${serve.authorizedKey}'' else null;
      };
    }
    (lib.mkIf cfg.enable { home.packages = [ wrapped ]; })
    (lib.mkIf starts.enable {
      assertions = [
        { assertion = cfg.enable; message = "programs.praxis.serveStarts needs programs.praxis.enable."; }
        { assertion = cfg.node != null; message = "programs.praxis.serveStarts needs programs.praxis.node: serve-starts starts only jobs signed to start on PRAXIS_NODE."; }
        { assertion = pkgs.stdenv.hostPlatform.isDarwin; message = "programs.praxis.serveStarts is a launchd agent, for macOS only."; }
      ];
      launchd.agents.praxis-serve-starts = {
        enable = true;
        config = {
          ProgramArguments = [ "${wrapped}/bin/praxis" "serve-starts" ];
          WatchPaths = [ jobsDir ];
          RunAtLoad = true;
          ProcessType = "Background";
          StandardOutPath = "${logDir}/serve-starts.log";
          StandardErrorPath = "${logDir}/serve-starts.log";
        };
      };
    })
    (lib.mkIf serve.enable {
      assertions = [
        { assertion = keyDefined; message = "programs.praxis.nodeServe.authorizedKey must be set (phobos's public key) when nodeServe is enabled."; }
        { assertion = cfg.node != null; message = "programs.praxis.nodeServe needs programs.praxis.node: node-serve refuses to start without PRAXIS_NODE."; }
        { assertion = !pkgs.stdenv.hostPlatform.isDarwin; message = "programs.praxis.nodeServe is not for macOS: phobos is the control plane, and its node-serve line is set up elsewhere."; }
      ];
    })
  ];
}
