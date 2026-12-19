# praxis

Runs the jobs agents prepare for Bobby. Replaces fleet-run, FleetRun.app, `fleet-run://` and the
claim-on-basis start/finish wrappers. Plan: `~/.lobby/ops/decisions/PLAN-2026-11-07-praxis.md`.

- A job is a script plus a manifest (boundary, pinned PATH, network, mounts, secret *names*, typed inputs,
  effect, undo). Its digest is what Bobby signs through chitin; `praxis run` refuses any change since.
- The journal (`~/.local/state/praxis/events.jsonl`) is the write-ahead record; `praxis sync` projects it
  into facto graph `praxis`. Current state and every named query are derived on read.
- A job never inherits the caller's environment. `sandbox` runs under sandbox-exec and is refused where
  sandbox-exec cannot run; `vm` (limactl) and `remote` (ssh) run on their `--target`.
- A job calls praxis for what every job needs (`src/injob.rs`; a local job finds the binary in `PRAXIS_BIN`):
  every GitHub call goes through cake (`cake gh read`, one GraphQL query for many pull requests), waits out
  GitHub's rate limit and logs each wait; a read cake's budget refuses exits 75 and is not retried; more than 10
  calls a minute from one job is a loop and is refused. `praxis gh -- <gh args>` refuses with 69 and sends
  nothing: cake has no narrow write verb for a raw gh call yet, and Praxis never falls back to raw gh. `praxis once --what W
  --done-if <check> -- <command>` skips work already done (checks: `praxis github merged|reviewed|pr-open`), so a
  job is safe to run again. `praxis wait --reason WHY --every S --max N -- <check>` logs every wait with its reason
  and next look, and a run's summary names any silence over a minute that no "next look in N s" line announced.

Status: slices a-d of step 2. `nix develop -c cargo test`: 64 passed (run by claude-break-glass,
2026-11-07). Slice e (sandbox-exec backend, per-job 1Password secrets): 78 tests passed. Slice f (`vm` via limactl,
`remote` via ssh; script and secrets on stdin; `env -i` for the job's environment; `--target`) is written
but untested, and has only run against fake launchers. Not built yet: browser sessions, the app.

Nodes (PLAN 8d): `Manifest.runs_on` (`anywhere` | node id | unset) is signed; `run` refuses on any other node.
`praxis sync-node <node>` (phobos dials out) pushes jobs placed on the node and pulls its results over the
forced command `praxis node-serve`. A job signed `anywhere` goes only to the node the chooser picks: sync-node
records that pick when it reaches the node (the first pick per job is its claim), the node takes the job only if
its own chooser picks it too, and every other node refuses to run it. The node runs only what its OWN chitin holds
an approval for; the push never grants execution. Example authorized_keys line on the node:
`command="env PRAXIS_NODE=orthrus PRAXIS_NO_SECRETS=1 /path/to/praxis node-serve",restrict ssh-ed25519 AAAA...`
The cypher in `queries/` has not been run against a live facto.

Planar boxes: a session's Bash runs in a box as a `remote` job, `--target <box>@planar-box` (the ssh alias that jumps
through fleet-lab). Praxis on phobos checks the signature, dials out and records the log and exit; the box holds no
praxis, no chitin key and no token. Its PATH is the box's, signed with `--path` (a `remote` job may list `/usr/local/bin`, `/usr/bin`, `/bin` and
their sbin dirs besides store paths: the box has no Nix, its golden image is its pin),
and HOME, USER and LOGNAME are the box login's own: a `remote` job inherits none of the caller's login variables (the
Mac's HOME and TMPDIR do not exist there), unless a signed `--var` sets one. A box as a full node (`node-serve`
behind `sync-node --target <box>@planar-box`) needs praxis and the job's approval on the box; it is not built.

Signing from the phone: set `PRAXIS_SIGN_URL_BASE` to the https address of the sign page (there is no default
host). Then the signing request, `praxis queue` and `praxis show` carry `<base>?job=<id>&digest=sha256:<hex>`,
only ids, no secrets. A job queued with `--start-on-sign NODE` is signed with the start line
`praxis-start: serve-starts on NODE as uid N`: once his signature lands in `PRAXIS_CHITIN_JOBS`,
`praxis serve-starts` (with `PRAXIS_NODE=NODE`, same uid) starts it, once. That command is one logged look and
exits; run it from a launchd `WatchPaths` or systemd `.path` unit on `PRAXIS_CHITIN_JOBS`, not a timer. It never
starts a job signed for a terminal start, and `praxis run` never uses an approval signed for it.

Batched signing: `praxis queue-batch <job>...` (jobs queued with `--no-chitin`) asks for one signature for the
safe jobs. The signed text lists each job with its own digest, so each still runs once and a job changed after
signing is refused while the others run. A job that widens what it may do (agent, secrets, sudo or root, network,
the sandbox off or looser than its kind, a writable mount reaching hooks or settings; `src/widening.rs`, read from
the job's signed fields) is left out, listed under `left out, signed alone:` with its reasons, and signed alone. A
batch signature never covers a widening, whatever its text says. `praxis show` names what a job widens.

Seats: a job of kind `seat` stands until stopped. It has no deadline (`timeout_secs` 0, the default for the kind;
any other value is refused), and when it exits praxis starts it again after 30 s, inside the same run: one
signature covers the whole stand. `praxis stop`, or SIGTERM from whatever supervises praxis, sends the seat's
process group SIGTERM and kills it 5 s later if it has not ended. Each exit is said in the run's log, and the run's
summary counts the starts. Its dry run is one start. A seat is a widening, so it is always signed alone. It is meant
for long-lived sessions such as fleet seats (a script that runs `rc-pty.sh claude ...`).

## What Praxis must be able to do

`requirements/must-do.json` is Bobby's list (2026-12-10) of what Praxis must do before it replaces the runner (start-run.sh, runs.sh). Each item is `now`, `pr` or `missing`, and `tests/must_do.rs` holds every claim to evidence: a `now` item names the tests that show it, a `pr` item links its pull request, and a `missing` item says what is missing. Praxis is done when every item is `now`.

## Use from a flake

Add `praxis.url = "github:bdelanghe/praxis";` to your inputs (with `inputs.nixpkgs.follows = "nixpkgs";`), import
`praxis.homeManagerModules.default` (also `homeModules.default`) into home-manager, and turn it on:

```nix
programs.praxis = {
  enable = true;
  node = "orthrus";         # PRAXIS_NODE
  noSecrets = true;         # PRAXIS_NO_SECRETS=1
  tools.chitin = "/Users/me/.local/bin/chitin";  # PRAXIS_CHITIN
};
```

The module installs praxis and nothing else: no daemon, unit, activation step or secret. Each setting is a variable praxis
already reads (`stateDir`, `jobNameSpec`, `chitinJobsDir`, `node`, `opVault`, `noSecrets`, `interpreter`, `factoUrl`,
`tools.<name>`); an unset one keeps praxis's own default. The variables go into a wrapper around `bin/praxis`, not session
variables, so launchd agents, ssh forced commands and jobs see them too; a caller's own value still wins for one run.
`checks.<system>.module` evaluates the module and runs the wrapper.
