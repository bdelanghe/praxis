# praxis

Runs the jobs agents prepare for Bobby. Replaces fleet-run, FleetRun.app, `fleet-run://` and the
claim-on-basis start/finish wrappers. Plan: `~/.lobby/ops/decisions/PLAN-2026-11-07-praxis.md`.

- A job is a script plus a manifest (boundary, pinned PATH, network, mounts, secret *names*, typed inputs,
  effect, undo). Its digest is what Bobby signs through chitin; `praxis run` refuses any change since.
- The journal (`~/.local/state/praxis/events.jsonl`) is the write-ahead record; `praxis sync` projects it
  into facto graph `praxis`. Current state and every named query are derived on read.
- Read-only jobs on a closed list run without a signature (`src/policy.rs`). `PRAXIS_POLICY` names a JSON
  file of entries; home renders it into the nix store and its wrapper sets the variable. A job runs on the
  policy only when it matches one entry exactly: script sha256, boundary, target, PATH, variables, network
  setting, and a timeout no longer than the entry allows. It must also have no secret, no read-write mount,
  no inputs, no undo script, and no hands step. Anything else still needs a signature. The run records
  `policy:<entry>` as its approval, and a policy approval is not used up. With no file named, nothing
  changes. On a node, `praxis run` reads that node's own `PRAXIS_POLICY`, so a push still grants nothing.
- A job never inherits the caller's environment. `sandbox` runs under sandbox-exec and is refused where
  sandbox-exec cannot run; `vm` (limactl) and `remote` (ssh) run on their `--target`.

Status: slices a-d of step 2. `nix develop -c cargo test`: 64 passed (run by claude-break-glass,
2026-11-07). Slice e (sandbox-exec backend, per-job 1Password secrets): 78 tests passed. Slice f (`vm` via limactl,
`remote` via ssh; script and secrets on stdin; `env -i` for the job's environment; `--target`) is written
but untested, and has only run against fake launchers. Not built yet: browser sessions, the app.

Nodes (PLAN 8d): `Manifest.runs_on` (`anywhere` | node id | unset) is signed; `run` refuses on any other node.
`praxis sync-node <node>` (phobos dials out) pushes jobs placed on the node and pulls its results over the
forced command `praxis node-serve`. The node runs only what its OWN chitin holds an approval for; the push
never grants execution. Example authorized_keys line on the node:
`command="env PRAXIS_NODE=orthrus PRAXIS_NO_SECRETS=1 /path/to/praxis node-serve",restrict ssh-ed25519 AAAA...`
The cypher in `queries/` has not been run against a live facto.
