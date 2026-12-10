# checks.<system>.module: evaluates the home-manager module against stub home.* options (no home-manager input, no network),
# then runs the wrapper it installs around a fake praxis that prints its PRAXIS_* and FACTO_URL environment.
{ self, system, pkgs }:
let
  inherit (pkgs) lib;
  stubs = {
    options.home.packages = lib.mkOption { type = lib.types.listOf lib.types.package; default = [ ]; };
    options.home.sessionVariables = lib.mkOption { type = lib.types.attrsOf lib.types.str; default = { }; };
  };
  eval = praxis: (lib.evalModules {
    modules = [ stubs self.homeManagerModules.default { _module.args.pkgs = pkgs; programs.praxis = praxis; } ];
  }).config;

  fake = pkgs.writeShellScriptBin "praxis" "${pkgs.coreutils}/bin/env | ${lib.getExe pkgs.gnugrep} -E '^(PRAXIS_|FACTO_URL=)' | LC_ALL=C ${pkgs.coreutils}/bin/sort";
  off = eval { };
  plain = eval { enable = true; };
  on = eval {
    enable = true;
    package = fake;
    stateDir = "/tmp/praxis state";
    jobNameSpec = "/etc/job-name.spec.json";
    node = "phobos";
    noSecrets = true;
    factoUrl = "http://127.0.0.1:9999";
    tools.chitin = "/opt/chitin";
  };
  want = {
    PRAXIS_STATE = "/tmp/praxis state";
    PRAXIS_JOB_NAME_SPEC = "/etc/job-name.spec.json";
    PRAXIS_NODE = "phobos";
    PRAXIS_NO_SECRETS = "1";
    FACTO_URL = "http://127.0.0.1:9999";
    PRAXIS_CHITIN = "/opt/chitin";
  };
  checks = [
    (lib.assertMsg (off.home.packages == [ ]) "disabled: nothing installed")
    (lib.assertMsg (plain.home.packages == [ self.packages.${system}.praxis ]) "enabled, no settings: this flake's praxis, unwrapped")
    (lib.assertMsg (plain.programs.praxis.environment == { }) "no settings: no variables")
    (lib.assertMsg (on.home.packages == [ on.programs.praxis.finalPackage ]) "settings: the wrapper is installed")
    (lib.assertMsg (on.programs.praxis.environment == want) "settings: each one sets its variable")
    (lib.assertMsg (on.home.sessionVariables == { }) "the wrapper carries the variables, not session variables")
  ];
  bin = lib.getExe on.programs.praxis.finalPackage;
  expected = pkgs.writeText "want" (lib.concatStrings (lib.sort (a: b: a < b) (lib.mapAttrsToList (k: v: "${k}=${v}\n") want)));
in
assert lib.all (x: x) checks;
pkgs.runCommand "praxis-module-check" { } ''
  # The wrapper sets every variable, even when the caller's environment has none of them.
  env -i ${bin} > got
  diff -u ${expected} got
  # --set-default: a caller's own value still wins for one run.
  env -i PRAXIS_STATE=/elsewhere ${bin} | grep -qx 'PRAXIS_STATE=/elsewhere'
  echo "module: ${toString (lib.length checks)} eval assertions and the wrapper's environment hold" > $out
''
