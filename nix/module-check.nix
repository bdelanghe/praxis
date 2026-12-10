# checks.<system>.module: evaluates the home-manager module against stub home.* options (no home-manager input, no network),
# then runs the wrapper it installs around a fake praxis that prints its PRAXIS_* and FACTO_URL environment. nodeServe is
# evaluated against a Linux and a Darwin nixpkgs (only the host's is built), and its forced command is run the same way.
{ self, system, pkgs }:
let
  inherit (pkgs) lib;
  stubs = {
    options.home.packages = lib.mkOption { type = lib.types.listOf lib.types.package; default = [ ]; };
    options.home.sessionVariables = lib.mkOption { type = lib.types.attrsOf lib.types.str; default = { }; };
    options.assertions = lib.mkOption { type = lib.types.listOf lib.types.unspecified; default = [ ]; };
  };
  evalWith = p: praxis: (lib.evalModules {
    modules = [ stubs self.homeManagerModules.default { _module.args.pkgs = p; programs.praxis = praxis; } ];
  }).config;
  eval = evalWith pkgs;
  # home-manager refuses a config whose assertions fail; these are the messages it would print.
  failed = c: map (a: a.message) (lib.filter (a: !a.assertion) c.assertions);
  hostIsLinux = pkgs.stdenv.hostPlatform.isLinux;
  linuxPkgs = if hostIsLinux then pkgs else import pkgs.path { system = "aarch64-linux"; };
  darwinPkgs = if pkgs.stdenv.hostPlatform.isDarwin then pkgs else import pkgs.path { system = "aarch64-darwin"; };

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
  phobosKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake phobos";
  served = evalWith linuxPkgs { enable = true; package = fake; node = "planar-1"; nodeServe = { enable = true; authorizedKey = phobosKey; }; };
  servedBin = "${served.programs.praxis.finalPackage}/bin/praxis";
  noKey = evalWith linuxPkgs { node = "planar-1"; nodeServe.enable = true; };
  noNode = evalWith linuxPkgs { nodeServe = { enable = true; authorizedKey = phobosKey; }; };
  onDarwin = evalWith darwinPkgs { node = "planar-1"; nodeServe = { enable = true; authorizedKey = phobosKey; }; };
  checks = [
    (lib.assertMsg (off.home.packages == [ ]) "disabled: nothing installed")
    (lib.assertMsg (plain.home.packages == [ self.packages.${system}.praxis ]) "enabled, no settings: this flake's praxis, unwrapped")
    (lib.assertMsg (plain.programs.praxis.environment == { }) "no settings: no variables")
    (lib.assertMsg (on.home.packages == [ on.programs.praxis.finalPackage ]) "settings: the wrapper is installed")
    (lib.assertMsg (on.programs.praxis.environment == want) "settings: each one sets its variable")
    (lib.assertMsg (on.home.sessionVariables == { }) "the wrapper carries the variables, not session variables")
    (lib.assertMsg (!off.programs.praxis.nodeServe.enable) "nodeServe: off by default")
    (lib.assertMsg (off.programs.praxis.nodeServe.authorizedKeysLine == null && on.programs.praxis.nodeServe.authorizedKeysLine == null) "nodeServe off: no line")
    (lib.assertMsg (failed off == [ ] && failed on == [ ]) "nodeServe off: no assertion fails")
    (lib.assertMsg (failed served == [ ]) "nodeServe on Linux with a key and a node: no assertion fails")
    (lib.assertMsg (served.programs.praxis.finalPackage != fake) "nodeServe: finalPackage is the wrapper, not the bare package")
    (lib.assertMsg (served.programs.praxis.nodeServe.authorizedKeysLine == ''command="${servedBin} node-serve",restrict ${phobosKey}'') "nodeServe on Linux: the line forces the wrapped praxis node-serve under restrict")
    (lib.assertMsg (served.home.packages == [ served.programs.praxis.finalPackage ] && served.home.sessionVariables == { }) "nodeServe: installs nothing beyond praxis itself")
    (lib.assertMsg (lib.length (failed noKey) == 1 && lib.hasInfix "authorizedKey must be set" (lib.head (failed noKey))) "nodeServe without a key: its assertion fails")
    (lib.assertMsg (noKey.programs.praxis.nodeServe.authorizedKeysLine == null) "nodeServe without a key: no line")
    (lib.assertMsg (lib.length (failed noNode) == 1 && lib.hasInfix "needs programs.praxis.node" (lib.head (failed noNode))) "nodeServe without a node: its assertion fails")
    (lib.assertMsg (lib.length (failed onDarwin) == 1 && lib.hasInfix "not for macOS" (lib.head (failed onDarwin))) "nodeServe on Darwin: its assertion fails")
  ];
  bin = lib.getExe on.programs.praxis.finalPackage;
  expected = pkgs.writeText "want" (lib.concatStrings (lib.sort (a: b: a < b) (lib.mapAttrsToList (k: v: "${k}=${v}\n") want)));
in
assert lib.all (x: x) checks;
pkgs.runCommand "praxis-module-check" { } (''
  # The wrapper sets every variable, even when the caller's environment has none of them.
  env -i ${bin} > got
  diff -u ${expected} got
  # --set-default: a caller's own value still wins for one run.
  env -i PRAXIS_STATE=/elsewhere ${bin} | grep -qx 'PRAXIS_STATE=/elsewhere'
'' + lib.optionalString hostIsLinux ''
  # nodeServe's forced command, run as sshd would (no environment): node-serve gets PRAXIS_NODE from the wrapper.
  env -i ${servedBin} node-serve | grep -qx 'PRAXIS_NODE=planar-1'
'' + ''
  echo "module: ${toString (lib.length checks)} eval assertions and the wrapper's environment hold" > $out
'')
