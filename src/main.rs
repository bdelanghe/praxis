//! praxis: list | show <id> | run <id> | start-script <script> | fleet-run | capabilities | live <name> | runs | serve-runs
//! | follow <run> | stop <run> | log <id> | queue | queue-batch | sitting | retire | resume | sync-node | node-serve | node
//! | serve-starts | query | sync | import-fleet-run, and for jobs to call: gh | once | github | wait (injob)
//! list, show, queue, queue-batch, node and sync-node take --json; query always prints JSON. Nothing here reads the caller's PATH.
use anyhow::{anyhow, bail, Context, Result};
use praxis::fold::{Page, Snapshot};
use praxis::journal::Journal;
use praxis::approval::Refusal;
use praxis::model::{Boundary, InputKind, InputSpec, Mode, Mount, SittingRef};
use praxis::ops::{self, QueueSpec, RunCtx};
use praxis::out::{self, Stream};
use praxis::{chitin, facto, import};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

const USAGE: &str = "usage:
  praxis list [--json]                         what is waiting (and what needs you)
  praxis show <id|name> [--json]               the review: script, boundary, effect, undo, state
  praxis run <id|name> [--apply] [--input NAME=value]... [--no-report]
        dry by default: the job gets PRAXIS_MODE=dry, runs only if it declared --dry-mode, changes nothing,
        and the last line printed is the one that applies it; --apply does it (PRAXIS_MODE=apply), detached:
        it returns at once with one line (name, run id, log, how to check) and outlives the terminal
  praxis start-script [--apply] [--asker SEAT] <script> [args...]   start-run: the job the script declares (`# job:
        <name>`, else its file name; the asker is --asker, else CHITIN_TITLE; the shared spec refuses a bad or duplicate name), queued once per script and arguments, signed like
        any job (a new one asks Bobby over chitin); dry by default, --apply starts it detached: one line with its run id
  praxis fleet-run [show <id> | <id> [--yes]]   fleet-run over its pending folder: imports it, then the list, show,
        the review and a dry run, or with --yes the apply
  praxis capabilities                          what this praxis can do, one verb per line (for wrappers)
  praxis runs [--json] [--skip N]              every run, newest first, one plain line each: name, state, dry or apply,
                                               where, run id, last log line (the source of truth for a run's state)
  praxis serve-runs                            the run list as a page on PRAXIS_RUNS_ADDR (default 127.0.0.1:8790):
                                               GET / (newest runs, no scrolling, WebMCP tool praxis_runs), /runs.json
                                               (the same as runs --json; ?skip=N), /events (server-sent, only on a change)
  praxis follow <run id|name>                  print a run's log as it grows until it ends, then its line from runs
  praxis stop <run id|name>                    stop a run (the newest open one of a name): only its owner, the seat
                                               (CHITIN_TITLE) or user that started it; the job's whole process group ends
  praxis log <id|name>                       the last run's output (for a name: its latest run, any version)
        a name (fleet:job-name/1, e.g. land/home) means its open job, else its latest version
  praxis live <name>                           is a run of <name> live, praxis's or start-run's? 0 and one line: yes; 1: no; 2: cannot tell
  praxis queue --name NAME --title T --why W --asker SEAT --kind K --effect E (--undo T | --undo-script FILE)
        [--boundary session|none|sandbox|vm|remote] [--target LIMA_INSTANCE|[USER@]HOST] [--runs-on anywhere|NODE] [--reason R] [--flake REF] [--path DIR]... [--var K=V]...
        [--network] [--agent] [--mount ro:/p|rw:/p]... [--secret ITEM]... [--input NAME:word|digits|text]...
        (--agent: the job may use Bobby's key through his ssh agent; only the socket is passed, signed, session or none only)
        [--start-on-sign NODE]  (signed: NODE's serve-starts pass starts it once Bobby signs, e.g. from his phone; no inputs)
        [--require-os macos|linux] [--require-arch aarch64|x86_64] [--require-mem-gb N] [--require-gui]
        [--require-capability C]... [--max-cost N] [--work build|compile|test|nix|large-clone|heavy]... [--data-in BYTES] [--data-out BYTES]
        [--timeout SECS] [--sitting ID --ord N] [--hands TEXT] [--dry-mode] [--sign apply|dry] [--no-chitin] (<script-file> | -)
  praxis queue-batch <id|name>... [--no-chitin] [--json]
        one signature for the safe jobs (queued with --no-chitin), each still runs once; a job that widens (agent,
        secrets, sudo, network, sandbox off or looser than its kind, writes to hooks or settings) is left out,
        named with its reasons, and signed alone (praxis queue without --no-chitin)
  praxis sitting new --title T --asker SEAT
  praxis retire <id|name> --reason R [--by WHO]
  praxis retire [--dry-run|--apply]            imported fleet-decisions scripts whose job has had its first real run:
                                               dry by default, it lists what would move into retired/ beside each and
                                               why any stays; --apply moves them (never deletes) and records each move
  praxis resume <id|name>                      Bobby did what a hands step asked
  praxis sync-node <node> [--target HOST] [--no-report]   push jobs placed on <node> (anywhere jobs the chooser picks it for, too), pull its results (ssh out only)
  praxis sync-node <node> --request push|pull  one half of a pass, for a carrier that is not ssh (a chitin message): prints the bytes <node>'s node-serve reads
  praxis sync-node <node> --answer push|pull   the other half: what that node-serve wrote, on stdin; a late or repeated answer only dedupes
  praxis sync-node <node> --say push|pull --to <seat> [--as <seat>]   the request half as one chitin say to the node's runner seat
  praxis sync-node <node> --answer push|pull --msg <id>   the answer from the blob that say's done ack names, instead of stdin
  praxis node-serve                            the forced command on a node (PRAXIS_NODE, PRAXIS_NO_SECRETS)
  praxis serve-starts [--no-report]            one look: start each job signed to start on signing on this node
        (PRAXIS_NODE); run it from a launchd WatchPaths or systemd path unit on PRAXIS_CHITIN_JOBS, not a timer
  praxis node announce --id NAME [--kind phobos|orthrus|planar|exe] [--tag T]... [--capability C]... [--gui]   record what this machine is
  praxis place <id|name>                       the node the chooser picks for a job, and why (changes nothing)
  praxis node list [--json]
  praxis query <waiting|awaiting-you|sitting-steps|job-runs|recent-done|nodes|job-reports|misfits> [PARAM] [--skip N]
        (PARAM: sitting id, job id, or an ISO time for recent-done and misfits)
  praxis sync [--facto URL]                    project the journal into facto (graph praxis)
  praxis import-fleet-run [DIR] [--declared]   read fleet-run's pending jobs (again is a no-op per script)
        show, run and log also take the fleet-run name of an imported job
        --declared (a fleet-decisions folder): only scripts with a `# job: <name>` line become jobs, under exactly
        that name; the rest are listed as skipped with the reason. A changed script is a new version of its job.
        After a job's first real successful run its script moves into DIR/retired/ (see praxis retire)
env: PRAXIS_JOB_NAME_SPEC (the shared fleet:job-name/1 spec; default ~/.local/state/fleet-decisions/job-name.spec.json), PRAXIS_NODE (this machine's node id, recorded on reports), PRAXIS_STATE (default ~/.local/state/praxis), RUNS_DIR (start-run.sh's run records; default ~/.local/state/runs), PRAXIS_CHITIN_JOBS (default ~/.local/state/chitin/jobs), FACTO_URL, PRAXIS_CHITIN,
     PRAXIS_SIGN_URL_BASE (the https sign page, e.g. on the tailnet; no default host: unset, no sign link is made)";

fn opt(a: &mut Vec<String>, name: &str) -> Result<Option<String>> {
    match a.iter().position(|x| x == name) {
        None => Ok(None),
        Some(i) => {
            if i + 1 >= a.len() {
                bail!("{name} needs a value");
            }
            let v = a.remove(i + 1);
            a.remove(i);
            Ok(Some(v))
        }
    }
}
fn opts(a: &mut Vec<String>, name: &str) -> Result<Vec<String>> {
    let mut v = vec![];
    while let Some(x) = opt(a, name)? {
        v.push(x);
    }
    Ok(v)
}
fn flag(a: &mut Vec<String>, name: &str) -> bool {
    match a.iter().position(|x| x == name) {
        Some(i) => {
            a.remove(i);
            true
        }
        None => false,
    }
}

fn home() -> Result<String> {
    std::env::var("HOME").map_err(|_| anyhow!("HOME is not set"))
}
fn journal() -> Result<Journal> {
    let dir = std::env::var("PRAXIS_STATE").map(PathBuf::from).or_else(|_| home().map(|h| PathBuf::from(h).join(".local/state/praxis")))?;
    Journal::open(dir)
}
/// A praxis job id, a fleet-run name an import recorded (import::resolve), or a job's declared name
/// (fleet:job-name/1: its open job, else its latest version). Anything else is passed through unchanged,
/// so a sitting id or an unknown id gets the command's own answer.
fn job_id(j: &Journal, arg: &str) -> Result<String> {
    let snap = Snapshot::from_events(&j.load()?);
    if snap.sitting(arg).is_some() {
        return Ok(arg.to_string());
    }
    Ok(import::resolve(&snap, arg).or_else(|| snap.job_named(arg).map(|x| x.id.clone())).unwrap_or_else(|| arg.to_string()))
}
fn caller_env() -> BTreeMap<String, String> {
    std::env::vars().collect()
}
fn ctx(inputs: BTreeMap<String, String>, report: bool, apply: bool) -> Result<RunCtx> {
    let home = home()?;
    // A node with PRAXIS_NO_SECRETS (orthrus, until a per-job service account exists) refuses every secret item.
    let secret_source: Box<dyn praxis::secrets::SecretSource> = if std::env::var("PRAXIS_NO_SECRETS").is_ok() {
        Box::new(praxis::secrets::Refuse("this node has no secret source (PRAXIS_NO_SECRETS); run the job where a per-job 1Password service account exists".into()))
    } else {
        Box::new(praxis::secrets::OpCli { home: home.clone(), vault: std::env::var("PRAXIS_OP_VAULT").unwrap_or_else(|_| "Praxis".into()), caller_env: caller_env() })
    };
    // Classes (home renders this into the nix store); a malformed file refuses every command rather than
    // silently running with none of it, or all of it, in force.
    let policy = praxis::policy::Policy::load(std::env::var("PRAXIS_POLICY").ok().map(PathBuf::from).as_deref())?;
    Ok(RunCtx {
        secret_source,
        starter: praxis::approval::this_start(),
        node_id: std::env::var("PRAXIS_NODE").unwrap_or_else(|_| "unannounced".into()),
        chitin_jobs_dir: chitin_jobs_dir(&home),
        runs_dir: praxis::live::runs_dir(&home),
        home,
        caller_env: caller_env(),
        inputs,
        interpreter: std::env::var("PRAXIS_INTERPRETER").unwrap_or_else(|_| praxis::run::DEFAULT_INTERPRETER.into()),
        report,
        apply,
        run_id: None,
        policy,
    })
}

fn kv(s: &str) -> Result<(String, String)> {
    s.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).ok_or_else(|| anyhow!("expected NAME=value, got {}", chitin::Shown::new(s)))
}

/// The two sign lines `praxis show` prints: where the sign stands and what starts the job, then the sign page. A signed
/// job's page line says it was signed, so neither line reads as a job still waiting for its sign.
fn sign_lines(sign: &praxis::approval::SignState, id: &str, link: Result<String, String>) -> [String; 2] {
    let page = match link {
        Ok(u) if sign.is_signed() => format!("sign page: {} (it was signed; see the line above)", chitin::Shown::new(&u)),
        Ok(u) => format!("sign: {}", chitin::Shown::new(&u)),
        Err(e) => chitin::Shown::new(&e).into_string(),
    };
    [chitin::Shown::new(&sign.line(id)).into_string(), page]
}

/// The https sign link for a job, or why there is none (shown, never a failure: the job is queued either way).
fn sign_link(job: &praxis::model::Job) -> Result<String, String> {
    praxis::approval::sign_url_here(job).unwrap_or_else(|| Err(format!("no sign link: {} is not set", praxis::approval::SIGN_URL_BASE_ENV)))
}

/// Where chitin keeps signed intents: `PRAXIS_CHITIN_JOBS`, else `~/.local/state/chitin/jobs`.
fn chitin_jobs_dir(home: &str) -> PathBuf {
    std::env::var("PRAXIS_CHITIN_JOBS").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(home).join(".local/state/chitin/jobs"))
}

/// One JSON line on stdout, through the one JSON writer (`out::json`): every hidden character a `\uXXXX` escape.
fn print_json<T: serde::Serialize>(v: &T) -> Result<()> {
    out::json_line(Stream::Out, v)?;
    Ok(())
}

/// One line on stdout: praxis's words with outside text in them, escaped whole at the sink. `Shown` is idempotent, so
/// text already escaped where it was formatted reads the same, and a newline anywhere in it cannot add a line.
fn say_out(l: &str) {
    out::line(Stream::Out, &chitin::Shown::new(l));
}

/// `say_out`, on stderr.
fn say_err(l: &str) {
    out::line(Stream::Err, &chitin::Shown::new(l));
}

/// The push request's bytes, for `sync-node --request push` and `--say push`. Each job left here is said with why, as
/// a full pass says it, but on stderr: stdout is the request itself, or chitin's own line.
fn push_half(j: &Journal, node: &str) -> Result<Vec<u8>> {
    let push = praxis::nodesync::push_request(j, node)?;
    for line in &push.kept {
        say_err(&format!("{node}: {line}"));
    }
    Ok(push.body)
}

extern "C" {
    fn setsid() -> i32;
}

/// Starts the run of job `id` as `praxis __run` in a session of its own and returns the one line that says so.
/// A new session has no controlling terminal, so closing the tab, terminal or session that started it sends it
/// no hangup, and it is in no process group of the caller's. Its output goes to `<state>/runs/<run id>.log`.
fn start_detached(j: &Journal, id: &str, inputs: &BTreeMap<String, String>, report: bool, rc: &RunCtx) -> Result<String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    let rid = ops::new_id(&format!("run|{id}"));
    let log = ops::run_log_path(j, &rid);
    let dir = log.parent().ok_or_else(|| anyhow!("no runs dir"))?;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let out = std::fs::OpenOptions::new().create_new(true).append(true).mode(0o600).open(&log).with_context(|| format!("create {}", chitin::Shown::new(&log.display().to_string())))?;
    let mut c = std::process::Command::new(std::env::current_exe()?);
    c.args(["__run", id, "--run-id", rid.as_str(), "--apply"]);
    if !report {
        c.arg("--no-report");
    }
    for (k, v) in inputs {
        c.arg("--input").arg(format!("{k}={v}"));
    }
    // Its stdin carries the start ticket (ops::detached_start_ticket), then closes.
    c.stdin(std::process::Stdio::piped()).stdout(out.try_clone()?).stderr(out);
    // SAFETY: setsid(2) is async-signal-safe and touches no memory of ours; it runs in the child before exec.
    unsafe {
        c.pre_exec(|| if setsid() < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    let snap = Snapshot::from_events(&j.load()?);
    let job = snap.job(id).ok_or_else(|| anyhow!("no job {}", chitin::Shown::new(id)))?;
    let label = if job.name.is_empty() { job.id.clone() } else { job.name.clone() };
    // Issued here, at the terminal, only if the signature passes for this start now; the run cannot detach without it.
    let ticket = ops::detached_start_ticket(j, job, inputs, &rid, rc)?;
    let mut child = c.spawn().context("start the run")?;
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("the run has no stdin for its start ticket"))?;
        // A run that has already exited cannot read it; what it recorded, or its log, says why (below).
        let _ = stdin.write_all(ticket.as_bytes());
    }
    await_started(j, &rid, &mut child, &log)?;
    Ok(format!("started {}, run {rid}, apply; log {}; check: praxis runs", chitin::Shown::new(&label), chitin::Shown::new(&log.display().to_string())))
}

/// Says "started" only once the run has really started: it waits until the run registers its start, and fails
/// with the reason when the run records a refusal instead (a second start, an expired signature, a secret that
/// cannot be read) or exits without either. The run's own gate, signature use and secrets all happen before
/// it registers, so a start that printed "started" is one that passed them.
fn await_started(j: &Journal, rid: &str, child: &mut std::process::Child, log: &std::path::Path) -> Result<()> {
    loop {
        let snap = Snapshot::from_events(&j.load()?);
        if snap.starts.iter().any(|s| s.id == rid) {
            return Ok(());
        }
        if let Some(r) = snap.run_end(rid) {
            bail!("run {rid} did not start: {}", chitin::Shown::new(&r.summary));
        }
        if let Some(status) = child.try_wait()? {
            // It may have registered or refused just before it exited.
            let snap = Snapshot::from_events(&j.load()?);
            if snap.starts.iter().any(|s| s.id == rid) {
                return Ok(());
            }
            if let Some(r) = snap.run_end(rid) {
                bail!("run {rid} did not start: {}", chitin::Shown::new(&r.summary));
            }
            // A log that cannot be read is not "it wrote nothing".
            let last = match std::fs::read_to_string(log) {
                Ok(t) => t.lines().rev().find(|l| !l.trim().is_empty()).map(|l| chitin::Shown::new(l).into_string()).unwrap_or_else(|| "it wrote nothing".into()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "it wrote nothing".into(),
                Err(e) => format!("its log could not be read ({})", chitin::Shown::new(&e.to_string())),
            };
            bail!("run {rid} did not start: it exited ({status}) before it registered; {last}; log {}", chitin::Shown::new(&log.display().to_string()));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// What this praxis can do, for wrappers deciding whether to hand over to it (start-run.praxis.sh, fleet-run.praxis):
/// a versioned first line, then one verb per line. A verb is listed only once its meaning is settled.
const CAPABILITIES: &str = "praxis capabilities 1
start-script
fleet-run
run
live
runs
follow
stop
log
list
show
retire
import-fleet-run";

/// The review of a job (or what a sitting or an unknown id is): `praxis show`.
fn show(j: &Journal, arg: &str, json: bool) -> Result<()> {
    let id = job_id(j, arg)?;
    let snap = Snapshot::from_events(&j.load()?);
    let Some(job) = snap.job(&id) else {
        out::line(Stream::Out, &chitin::Shown::new(&ops::describe(&snap, &id)));
        if let Some(s) = snap.sitting(&id) {
            for st in snap.q_sitting_steps(&s.id, Page::first()) {
                say_out(&format!("  {}. {} [{}] {}", st.ord, chitin::Shown::new(&st.title), st.state.as_str(), if st.hands { "(hands)" } else { "" }));
            }
            return Ok(());
        }
        bail!("nothing to show");
    };
    // Gap 1: after a sign, say "signed, not started" and what starts it, never "waiting" alone.
    let sign = ops::sign_state(j, &snap, job, &ctx(BTreeMap::new(), false, false)?)?;
    if json {
        return print_json(&serde_json::json!({ "job": job, "state": snap.state_of(&id), "note": snap.state_note(&id), "sign_state": sign.as_str(), "sign_line": sign.line(&id), "digest": job.digest(), "link": praxis::fold::job_link(&id), "sign_url": sign_link(job).ok(), "runs": snap.q_job_runs(&id, Page::first()) }));
    }
    out::line(Stream::Out, &chitin::Shown::new(&ops::describe(&snap, &id)));
    let [state, page] = sign_lines(&sign, &id, sign_link(job));
    out::line(Stream::Out, &chitin::Shown::new(&state));
    out::line(Stream::Out, &chitin::Shown::new(&page));
    say_out("");
    out::line(Stream::Out, &chitin::Shown::new(&class_line(job, &snap)?));
    // The review's rows, each escaped field by field in `ops::review`; each row is a line of its own here.
    out::lines(Stream::Out, &ops::review(job).as_str().lines().map(chitin::Shown::new).collect::<Vec<_>>());
    let listing = |sha: &str| -> Result<()> {
        for (n, l) in String::from_utf8_lossy(&j.get_blob(sha)?).lines().enumerate() {
            say_out(&format!("{:>4}  {}", n + 1, chitin::Shown::new(&l.replace('\t', "    "))));
        }
        Ok(())
    };
    if let Some(h) = &job.hands {
        say_out(&format!("hands step: {}", chitin::Shown::new(h)));
    } else if let Some(sha) = &job.script_sha256 {
        listing(sha)?;
    }
    if let Some(sha) = &job.manifest.undo_script_sha256 {
        out::block(Stream::Out, "\nundo script:");
        listing(sha)?;
    }
    Ok(())
}

/// The `praxis show` row saying which class would cover `job`, or why none does. No `PRAXIS_POLICY` named:
/// says so plainly rather than silently matching nothing.
fn class_line(job: &praxis::model::Job, snap: &Snapshot) -> Result<String> {
    let Some(policy) = praxis::policy::Policy::load(std::env::var("PRAXIS_POLICY").ok().map(PathBuf::from).as_deref())? else {
        return Ok("class: no PRAXIS_POLICY named; every job needs Bobby's own signature".into());
    };
    let now = praxis::clock::now_secs();
    let from = snap.imports.iter().find(|si| si.job == job.id).map(|si| si.from.as_str());
    Ok(match policy.class_for(job, from, now) {
        Some(c) => format!("class: {} ({})", c.name, match &c.approver {
            praxis::policy::Approver::Bobby => "bobby signs".to_string(),
            praxis::policy::Approver::Seats(seats) => format!("{} may sign", seats.join(", ")),
        }),
        // class_for found no admitting class, so the first class whose job_names matches (if any) cannot
        // admit it either — its class_admits is the same check class_for already ran and found Err for.
        None => match policy.explain(job, from, now) {
            Some(Err(why)) => format!("class: none ({why})"),
            Some(Ok(_)) | None => "class: none (no class's job_names match this job's name)".into(),
        },
    })
}

/// Asks chitin for Bobby's apply signature on `job`, unless `skip`; one plain line on how it went.
fn ask_signature(job: &praxis::model::Job, why: &str, skip: bool) -> String {
    if skip {
        return format!("{why}; not asked for one (--no-chitin)");
    }
    match chitin::queue_intent(&home().unwrap_or_default(), job, Mode::Apply) {
        Ok(i) => format!("{why}; queued intent {i} for Bobby over chitin: sign it on the sign page, then start it again with --apply"),
        Err(e) => format!("{why}; chitin did not take the request: {}", chitin::Shown::new(&e.to_string())),
    }
}

/// `praxis start-script [--apply] [--no-report] [--no-chitin] [--asker SEAT] <script> [args...]`, which is start-run's
/// `start-run <script> [--apply] [args...]`. Praxis flags go before the script or right after it; from the first other
/// word after the script (or after a `--`) on, everything is the script's own arguments, which are signed with it.
/// Finds or queues the script's job (`import::job_for_script`: its `# job:` name, duplicates refused through the shared
/// spec), asks for Bobby's signature when the job is new or its signature no longer holds, and says where the signature
/// stands. Returns the arguments of the `praxis run` that follows: dry by default; with --apply a detached start, which
/// prints its run id. There is no unsigned start: a script he names at his own terminal is signed like any other job.
fn start_script(a: Vec<String>) -> Result<Vec<String>> {
    let (mut flags, mut script, mut args, mut asker) = (vec![], None, vec![], None);
    let mut it = a.into_iter();
    while let Some(x) = it.next() {
        match x.as_str() {
            "--apply" | "--no-report" | "--no-chitin" => flags.push(x),
            "--asker" => asker = Some(it.next().ok_or_else(|| anyhow!("--asker needs a value"))?),
            "--" => {
                if script.is_none() {
                    script = it.next();
                }
                break;
            }
            _ if script.is_none() => script = Some(x),
            _ => {
                args.push(x);
                break;
            }
        }
    }
    args.extend(it);
    let script = script.ok_or_else(|| anyhow!("start-script <script> [--apply] [args...]"))?;
    let no_chitin = flags.iter().any(|f| f == "--no-chitin");
    // Before anything is journaled: a job with no asking seat could never be queued for Bobby's signature.
    let asker = chitin::resolve_seat(asker, std::env::var("CHITIN_TITLE").ok(), "--asker")?;
    let j = journal()?;
    let c = ctx(BTreeMap::new(), false, false)?;
    // A run that died without recording its end would hold its name for good.
    ops::mark_stale(&j, &c.node_id)?;
    let names = praxis::name::load(&praxis::name::spec_path(&home()?)).map_err(|e| anyhow!("{}", chitin::Shown::new(&e)))?;
    let s = import::job_for_script(&j, &names, std::path::Path::new(&script), &args, &asker)?;
    let job = &s.job;
    if s.queued {
        say_err(&format!("queued job {} for {}{}; review: praxis show {}", job.id, chitin::Shown::new(&job.name), s.replaced.as_ref().map(|r| format!(", replacing job {}", chitin::Shown::new(r))).unwrap_or_default(), job.id));
    } else {
        say_err(&format!("job {} for {}, already queued for this script{}; review: praxis show {}", job.id, chitin::Shown::new(&job.name), if args.is_empty() { "" } else { " and these arguments" }, job.id));
    }
    let signing = match ops::signature(&j, job, &c)? {
        Ok(_) => "signed: an apply starts it".to_string(),
        Err(Refusal::NoApproval) if !s.queued => "awaiting Bobby's signature (asked for when it was queued); once signed, start it again with --apply".into(),
        Err(Refusal::NoApproval) => ask_signature(job, "it needs Bobby's signature", no_chitin),
        // A signing record that could not be read is not a missing signature: say so, and ask for none.
        Err(e @ Refusal::Unreadable(_)) => format!("{e}; not asked for a new signature"),
        Err(e) => ask_signature(job, &format!("its signature does not hold ({})", chitin::Shown::new(&e.to_string())), no_chitin),
    };
    say_err(&signing);
    let mut run = vec![job.id.clone()];
    run.extend(flags.into_iter().filter(|f| f != "--no-chitin"));
    Ok(run)
}

/// fleet-run's verbs over its pending folder (`$FLEET_RUN_DIR/pending`, default ~/.local/state/fleet-run/pending) as
/// Praxis jobs. Each pending script is imported first (again is a no-op per script). Then: nothing is `list`;
/// `show <id>` is `show`; `<id>` is the review, a signature request while it has none, and a dry run whose last line
/// applies it; `<id> --yes` is the apply, started detached once signed. Returns the command and its arguments.
fn fleet_run(a: Vec<String>) -> Result<(String, Vec<String>)> {
    let dir = std::env::var("FLEET_RUN_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(home().unwrap_or_default()).join(".local/state/fleet-run")).join("pending");
    let j = journal()?;
    // No pending folder is the one way to have nothing to import; one that cannot be checked is an error, not "nothing waiting".
    let pending = match std::fs::metadata(&dir) {
        Ok(m) => m.is_dir(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => bail!("the fleet-run pending folder {} could not be read: {}", chitin::Shown::new(&dir.display().to_string()), chitin::Shown::new(&e.to_string())),
    };
    if pending {
        let names = praxis::name::load(&praxis::name::spec_path(&home()?)).map_err(|e| anyhow!("{}", chitin::Shown::new(&e)))?;
        match import::import_dir(&j, &dir, &names) {
            Ok((jobs, _)) => {
                for x in &jobs {
                    say_err(&format!("imported {} as job {} ({})", chitin::Shown::new(import::legacy_name(x).unwrap_or(x.name.as_str())), x.id, chitin::Shown::new(&x.name)));
                }
            }
            Err(e) => say_err(&format!("not every pending script could be imported: {}", chitin::Shown::new(&format!("{e:#}")))),
        }
    }
    match a.as_slice() {
        [] => Ok(("list".into(), vec![])),
        [s, id] if s == "show" => Ok(("show".into(), vec![id.clone()])),
        [id] => {
            show(&j, id, false)?;
            let jid = job_id(&j, id)?;
            if let Some(job) = Snapshot::from_events(&j.load()?).job(&jid).cloned() {
                let c = ctx(BTreeMap::new(), false, false)?;
                say_err(&match ops::signature(&j, &job, &c)? {
                    Ok(_) => format!("signed: fleet-run {} --yes starts it", chitin::Shown::new(id)),
                    Err(Refusal::NoApproval) => ask_signature(&job, "it needs Bobby's signature", false),
                    Err(e @ Refusal::Unreadable(_)) => format!("{e}; not asked for a new signature"),
                    Err(e) => ask_signature(&job, &format!("its signature does not hold ({})", chitin::Shown::new(&e.to_string())), false),
                });
            }
            Ok(("run".into(), vec![id.clone()]))
        }
        [id, yes] if yes == "--yes" => Ok(("run".into(), vec![id.clone(), "--apply".into()])),
        _ => bail!("fleet-run [show <id> | <id> [--yes]]"),
    }
}

fn main() {
    // A panic's message can carry outside text: printed through Shown, not raw (out::install_panic_hook).
    out::install_panic_hook();
    if let Err(e) = real_main() {
        // Every error is one line: Shown::new escapes \n too, so outside text inside an error cannot add a line.
        out::line(Stream::Err, &chitin::Shown::new(&format!("praxis: {e:#}")));
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    if a.is_empty() || matches!(a[0].as_str(), "-h" | "help") {
        out::block(Stream::Out, USAGE);
        out::block(Stream::Out, praxis::injob::USAGE);
        return Ok(());
    }
    let mut cmd = a.remove(0);
    // The in-job verbs first: their arguments (gh's --json among them) pass through untouched.
    if let Some(code) = praxis::injob::command(&cmd, &a, &mut praxis::injob::System::from_env()) {
        std::process::exit(code);
    }
    // start-script passes everything after the script to it, so it is read before any flag is taken out.
    if cmd == "start-script" {
        a = start_script(a)?;
        cmd = "run".into();
    }
    let json = flag(&mut a, "--json");
    if cmd == "fleet-run" {
        (cmd, a) = fleet_run(a)?;
    }
    match cmd.as_str() {
        "list" => {
            let j = journal()?;
            let snap = Snapshot::from_events(&j.load()?);
            let rows = snap.q_waiting(Page::first());
            if json {
                return print_json(&rows);
            }
            if rows.is_empty() {
                out::block(Stream::Out, "Nothing waiting.");
            }
            for r in &rows {
                say_out(&format!("{}  {}  [{}, {}]  from {}", r.id, chitin::Shown::new(&r.title), r.state.as_str(), r.boundary.as_str(), chitin::Shown::new(&r.asker)));
                say_out(&format!("    {}", chitin::Shown::new(&r.link)));
            }
            for s in snap.q_awaiting_you(Page::first()) {
                say_out(&format!("NEEDS YOU  {}  {}", s.job, chitin::Shown::new(&s.title)));
            }
        }
        "show" => show(&journal()?, a.first().ok_or_else(|| anyhow!("show <id>"))?, json)?,
        "capabilities" => out::block(Stream::Out, CAPABILITIES),
        // `__run` is the detached run itself, started by `run --apply` (see `start_detached`); not for people.
        "run" | "__run" => {
            let id = a.first().ok_or_else(|| anyhow!("run <id>"))?.clone();
            let mut inputs = BTreeMap::new();
            for s in opts(&mut a, "--input")? {
                let (k, v) = kv(&s)?;
                inputs.insert(k, v);
            }
            let report = !flag(&mut a, "--no-report");
            // Dry by default: without --apply the job runs with PRAXIS_MODE=dry (only if it declared a dry mode) and
            // nothing is used up or moved; the last line printed is the one that applies it.
            let apply = flag(&mut a, "--apply");
            let run_id = opt(&mut a, "--run-id")?;
            let j = journal()?;
            let id = job_id(&j, &id)?;
            let mut c = ctx(inputs.clone(), report, apply)?;
            if cmd == "run" {
                // A run that died without recording its end would hold its job Running (and its name) for good.
                ops::mark_stale(&j, &c.node_id)?;
            }
            if cmd == "run" && apply {
                // An apply starts detached and returns at once with one line. Refusals still come back here first.
                ops::check_start(&j, &id, &c)?;
                say_out(&start_detached(&j, &id, &inputs, report, &c)?);
                return Ok(());
            }
            if cmd == "__run" {
                let rid = run_id.ok_or_else(|| anyhow!("__run needs --run-id"))?;
                if rid.len() != 12 || !rid.chars().all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()) {
                    bail!("run id {} is not 12 lowercase hex characters", chitin::Shown::new(&rid));
                }
                // The foreground start's ticket, on stdin: no ticket that matches, no run.
                let mut ticket = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut ticket).context("read the start ticket")?;
                // It has no terminal of its own: it starts as the terminal start that issued the ticket.
                c.starter = ops::check_detached_start_ticket(&j, &id, &inputs, &rid, &ticket)?;
                c.run_id = Some(rid);
            }
            // Writes here never panic: after a hangup or a closed pipe (`praxis run x | head`) println! would panic on the
            // failed write, and the run would never be recorded, leaving the job Running. A lost line is the lesser harm.
            let say = |err: bool, line: &str| out::line(if err { Stream::Err } else { Stream::Out }, &chitin::Shown::new(line));
            let r = ops::run_job(&j, &id, &c, &mut |stream, line| say(stream == "err", line))?;
            say(true, &format!("== {}", r.run.summary));
            for line in &r.script {
                say(true, line);
            }
            if let Some(line) = &r.apply_line {
                say(false, "dry run: nothing was applied. To apply:");
                say(false, line);
                if !r.run.succeeded() {
                    std::process::exit(r.run.exit.filter(|c| *c != 0).unwrap_or(1));
                }
                return Ok(());
            }
            match &r.report {
                Ok(_) => say(true, "reported to the asker over chitin"),
                Err(e) => say(true, &format!("could not report over chitin ({e}); tell the asker: {}", chitin::report_text(Snapshot::from_events(&j.load()?).job(&id).expect("just ran"), &r.run))),
            }
            if !r.run.succeeded() {
                std::process::exit(r.run.exit.filter(|c| *c != 0).unwrap_or(1));
            }
        }
        "runs" => {
            let j = journal()?;
            let skip = opt(&mut a, "--skip")?.map(|s| s.parse::<usize>()).transpose()?.unwrap_or(0);
            let node = std::env::var("PRAXIS_NODE").unwrap_or_else(|_| "unannounced".into());
            let runs_dir = praxis::live::runs_dir(&home()?);
            let rows = ops::runs(&j, &node, Page { skip, limit: 100 }, &runs_dir)?;
            if json {
                // The same serializer as the page's GET /runs.json (out::json), written as data.
                out::data(Stream::Out, praxis::page::runs_json(&rows).as_bytes());
                return Ok(());
            }
            if rows.is_empty() {
                out::block(Stream::Out, "No runs.");
            }
            for r in &rows {
                out::line(Stream::Out, &chitin::Shown::new(&ops::run_list_line(r)));
            }
        }
        "serve-runs" => {
            let j = journal()?;
            let node = std::env::var("PRAXIS_NODE").unwrap_or_else(|_| "unannounced".into());
            let addr = std::env::var("PRAXIS_RUNS_ADDR").unwrap_or_else(|_| praxis::page::DEFAULT_ADDR.into());
            let listener = std::net::TcpListener::bind(&addr).with_context(|| format!("listen on {}", chitin::Shown::new(&addr)))?;
            // Subscribed before the first look, so no write after it is missed.
            let changes = j.subscribe()?;
            let wake = move || praxis::journal::wait_change(&changes);
            let cfg = praxis::page::Config::default();
            say_out(&format!("serving the run list on http://{}/ (runs.json, events); it looks again only when the record changes", listener.local_addr()?));
            let runs_dir = praxis::live::runs_dir(&home()?);
            // The same rows as `praxis runs` (stale runs on this node are marked first), and the whole list's size.
            let source = move |page: Page| -> Result<(Vec<praxis::fold::RunRow>, usize)> {
                let rows = ops::runs(&j, &node, page, &runs_dir)?;
                Ok((rows, ops::run_count(&j, &runs_dir)?))
            };
            praxis::page::serve(listener, Box::new(source), Box::new(wake), cfg,Box::new(|line: &str| say_err(&format!("praxis serve-runs: {}", chitin::Shown::new(line)))))?;
        }
        "follow" => {
            let j = journal()?;
            let key = a.first().ok_or_else(|| anyhow!("follow <run id|name>"))?.clone();
            let node = std::env::var("PRAXIS_NODE").unwrap_or_else(|_| "unannounced".into());
            let runs_dir = praxis::live::runs_dir(&home()?);
            let line = ops::follow(&j, &key, &node, &runs_dir, &mut |l| out::line(Stream::Out, &chitin::Shown::new(l)))?;
            out::line(Stream::Out, &chitin::Shown::new(&line));
        }
        "stop" => {
            let j = journal()?;
            let key = a.first().ok_or_else(|| anyhow!("stop <run id|name>"))?.clone();
            let node = std::env::var("PRAXIS_NODE").unwrap_or_else(|_| "unannounced".into());
            let runs_dir = praxis::live::runs_dir(&home()?);
            out::line(Stream::Out, &chitin::Shown::new(&ops::stop(&j, &key, &node, &caller_env(), &runs_dir)?));
        }
        "live" => {
            // For start-run.sh, which asks before it starts: 0 and one line when live, 1 when not, 2 when praxis cannot tell.
            let answer = (|| -> Result<Option<String>> {
                let name = a.first().ok_or_else(|| anyhow!("live <name>"))?;
                let snap = Snapshot::from_events(&journal()?.load()?);
                praxis::live::check(&snap, &praxis::live::runs_dir(&home()?), name, "")
            })();
            match answer {
                Ok(Some(line)) => out::line(Stream::Out, &chitin::Shown::new(&line)),
                Ok(None) => std::process::exit(1),
                Err(e) => {
                    say_err(&format!("praxis: {}", chitin::Shown::new(&format!("{e:#}"))));
                    std::process::exit(2);
                }
            }
        }
        "log" => {
            let j = journal()?;
            let arg = a.first().ok_or_else(|| anyhow!("log <id|name>"))?.clone();
            let id = job_id(&j, &arg)?;
            let snap = Snapshot::from_events(&j.load()?);
            // A declared name gives its latest run, whichever version of the job made it; an id gives that job's last run.
            let by_name = if snap.job(&arg).is_none() && import::resolve(&snap, &arg).is_none() { snap.latest_run_named(&arg).cloned() } else { None };
            let r = match by_name {
                Some(r) => r,
                None => snap.q_job_runs(&id, Page::first()).pop().ok_or_else(|| anyhow!("{}", chitin::Shown::new(&ops::describe(&snap, &id))))?,
            };
            say_out(&format!("== run {}{}  {} -> {}  {}", chitin::Shown::new(&r.id), if r.name.is_empty() { String::new() } else { format!(" ({})", chitin::Shown::new(&r.name)) }, chitin::Shown::new(&r.started_at.to_string()), chitin::Shown::new(&r.ended_at.to_string()), chitin::Shown::new(&r.summary)));
            if r.output_bytes > 0 {
                for l in String::from_utf8_lossy(&j.get_blob(&r.output_digest)?).lines() {
                    let v: serde_json::Value = serde_json::from_str(l)?;
                    say_out(&format!("{}  {}", if v["stream"] == "err" { "E" } else { "O" }, chitin::Shown::new(v["line"].as_str().unwrap_or(""))));
                }
            }
        }
        "queue" => {
            let mut s = QueueSpec::default();
            let need = |v: Option<String>, n: &str| v.ok_or_else(|| anyhow!("--{n} is required"));
            s.name = need(opt(&mut a, "--name")?, "name")?;
            s.title = need(opt(&mut a, "--title")?, "title")?;
            s.why = need(opt(&mut a, "--why")?, "why")?;
            s.asker = need(opt(&mut a, "--asker")?, "asker")?;
            s.kind = need(opt(&mut a, "--kind")?, "kind")?;
            s.effect = need(opt(&mut a, "--effect")?, "effect")?;
            s.undo = opt(&mut a, "--undo")?;
            if let Some(f) = opt(&mut a, "--undo-script")? {
                s.undo_script = Some(std::fs::read(&f).with_context(|| format!("read {}", chitin::Shown::new(&f)))?);
            }
            s.boundary = opt(&mut a, "--boundary")?.map(|b| Boundary::parse(&b).ok_or_else(|| anyhow!("unknown boundary {}", chitin::Shown::new(&b)))).transpose()?;
            s.reason = opt(&mut a, "--reason")?;
            s.target = opt(&mut a, "--target")?;
            s.runs_on = opt(&mut a, "--runs-on")?;
            let req = praxis::model::Requires {
                os: opt(&mut a, "--require-os")?,
                arch: opt(&mut a, "--require-arch")?,
                min_mem_gb: opt(&mut a, "--require-mem-gb")?.map(|v| v.parse::<u32>()).transpose()?,
                gui_session: flag(&mut a, "--require-gui"),
                capabilities: opts(&mut a, "--require-capability")?,
                max_cost: opt(&mut a, "--max-cost")?.map(|v| v.parse::<u32>()).transpose()?.unwrap_or(0),
                work: opts(&mut a, "--work")?,
            };
            if req != praxis::model::Requires::default() {
                s.requires = Some(req);
            }
            let (data_in, data_out) = (opt(&mut a, "--data-in")?.map(|v| v.parse::<u64>()).transpose()?, opt(&mut a, "--data-out")?.map(|v| v.parse::<u64>()).transpose()?);
            if data_in.is_some() || data_out.is_some() {
                s.data = Some(praxis::model::DataEstimate { inputs_bytes: data_in, outputs_bytes: data_out });
            }
            s.flake = opt(&mut a, "--flake")?;
            s.path = opts(&mut a, "--path")?;
            for v in opts(&mut a, "--var")? {
                let (k, v) = kv(&v)?;
                s.vars.insert(k, v);
            }
            s.network = flag(&mut a, "--network");
            s.agent = flag(&mut a, "--agent");
            s.start_on_sign = opt(&mut a, "--start-on-sign")?;
            for m in opts(&mut a, "--mount")? {
                let (mode, p) = m.split_once(':').ok_or_else(|| anyhow!("--mount ro:/path or rw:/path"))?;
                s.mounts.push(Mount { path: p.to_string(), rw: match mode { "rw" => true, "ro" => false, _ => bail!("--mount ro:/path or rw:/path") } });
            }
            s.secrets = opts(&mut a, "--secret")?;
            for i in opts(&mut a, "--input")? {
                let (name, kind) = i.split_once(':').ok_or_else(|| anyhow!("--input NAME:word|digits|text"))?;
                s.inputs.push(InputSpec { name: name.into(), kind: match kind { "word" => InputKind::Word, "digits" => InputKind::Digits, "text" => InputKind::Text, _ => bail!("--input kind is word|digits|text") } });
            }
            s.timeout_secs = opt(&mut a, "--timeout")?.map(|t| t.parse::<u64>()).transpose()?;
            let sitting = opt(&mut a, "--sitting")?;
            let ord = opt(&mut a, "--ord")?;
            s.sitting = match (sitting, ord) {
                (Some(id), Some(o)) => Some(SittingRef { id, ord: o.parse()? }),
                (None, None) => None,
                _ => bail!("--sitting and --ord go together"),
            };
            s.hands = opt(&mut a, "--hands")?;
            let no_chitin = flag(&mut a, "--no-chitin");
            s.dry_mode = flag(&mut a, "--dry-mode");
            // What the requested signature covers: an apply signature covers dry runs too; a dry one never an apply.
            let sign = match opt(&mut a, "--sign")?.as_deref() {
                None | Some("apply") => praxis::model::Mode::Apply,
                Some("dry") => praxis::model::Mode::Dry,
                Some(o) => bail!("--sign dry|apply, not {}", chitin::Shown::new(o)),
            };
            match (s.hands.is_some(), a.as_slice()) {
                (true, []) => {}
                (false, [f]) if f == "-" => {
                    let mut b = vec![];
                    std::io::stdin().read_to_end(&mut b)?;
                    s.script = Some(b);
                }
                (false, [f]) => s.script = Some(std::fs::read(f).with_context(|| format!("read {}", chitin::Shown::new(f)))?),
                _ => bail!("give the script file (or - for stdin), or --hands TEXT with no script"),
            }
            let j = journal()?;
            let names = praxis::name::load(&praxis::name::spec_path(&home()?)).map_err(|e| anyhow!("{}", chitin::Shown::new(&e)))?;
            let job = ops::queue(&j, s, &names)?;
            // The job is journaled first; asking chitin for Bobby's signature may fail without losing it.
            let signing = if no_chitin { "not asked for a signature (--no-chitin)".to_string() } else {
                match chitin::queue_intent(&home()?, &job, sign) { Ok(i) => format!("queued intent {i} for Bobby's signature over chitin"), Err(e) => format!("queued, but chitin did not take the signature request: {}", chitin::Shown::new(&e.to_string())) }
            };
            if json {
                return print_json(&serde_json::json!({ "id": job.id, "link": praxis::fold::job_link(&job.id), "sign_url": sign_link(&job).ok(), "digest": job.digest(), "signing": signing }));
            }
            say_out(&format!("queued {}  {}", job.id, praxis::fold::job_link(&job.id)));
            say_out(&signing);
            say_out(&match sign_link(&job) { Ok(u) => format!("sign: {u}"), Err(e) => e });
        }
        "place" => {
            let j = journal()?;
            let id = job_id(&j, a.first().ok_or_else(|| anyhow!("place <id|name>"))?)?;
            let snap = Snapshot::from_events(&j.load()?);
            let job = snap.job(&id).ok_or_else(|| anyhow!("no job {}", chitin::Shown::new(&id)))?;
            let id = chitin::Shown::new(&id);
            match job.manifest.runs_on.as_deref() {
                None => say_out(&format!("{id}: not placed; it runs on the node it was queued on")),
                Some("anywhere") => match (snap.placement(id.as_str()), praxis::place::choose(&snap.nodes, job)) {
                    (Some((node, why)), _) => say_out(&format!("{id}: {}  (dispatched by sync-node; {})", chitin::Shown::new(&node.to_string()), chitin::Shown::new(&why.to_string()))),
                    (None, Ok((node, why))) => say_out(&format!("{id}: {}  ({}; sync-node {} sends it there)", chitin::Shown::new(&node.to_string()), chitin::Shown::new(&why.to_string()), chitin::Shown::new(&node.to_string()))),
                    (None, Err(e)) => bail!("{id}: {}", chitin::Shown::new(&e.to_string())),
                },
                Some(n) => say_out(&format!("{id}: {}  (signed: runs_on {})", chitin::Shown::new(n), chitin::Shown::new(n))),
            }
        }
        "queue-batch" => {
            let no_chitin = flag(&mut a, "--no-chitin");
            if a.is_empty() {
                bail!("queue-batch <id|name>... [--no-chitin] [--json]");
            }
            let j = journal()?;
            let ids = a.iter().map(|x| job_id(&j, x)).collect::<Result<Vec<_>>>()?;
            let b = ops::queue_batch(&j, &ids)?;
            // The same request queue makes, for the batch: one intent over chitin, and the https sign link.
            let signing = if no_chitin { "not asked for a signature (--no-chitin)".to_string() } else {
                match chitin::queue_batch_intent(&home()?, &b) { Ok(i) => format!("queued intent {i} for one signature over chitin"), Err(e) => format!("chitin did not take the signature request: {}", chitin::Shown::new(&e.to_string())) }
            };
            let link = praxis::approval::batch_sign_url_here(&b).unwrap_or_else(|| Err(format!("no sign link: {} is not set", praxis::approval::SIGN_URL_BASE_ENV)));
            let left: Vec<(String, String, String)> = b.left_out.iter().map(|(x, w)| (x.id.clone(), x.name.clone(), praxis::widening::reasons(w))).collect();
            if json {
                return print_json(&serde_json::json!({
                    "batch": b.id, "digest": b.digest, "jobs": b.jobs.iter().map(|x| &x.id).collect::<Vec<_>>(), "start": b.start.line(),
                    "left_out": left.iter().map(|(id, name, why)| serde_json::json!({ "id": id, "name": name, "reasons": why })).collect::<Vec<_>>(),
                    "sign_url": link.as_ref().ok(), "signing": signing
                }));
            }
            say_out(&format!("batch {}: one signature for {} jobs, each runs once", b.id, b.jobs.len()));
            say_out(&signing);
            say_out(&match &link { Ok(u) => format!("sign: {u}"), Err(e) => e.clone() });
            for x in &b.jobs {
                say_out(&format!("  {}  {}  {}", chitin::Shown::new(&x.id), chitin::Shown::new(&x.name), chitin::Shown::new(&x.title)));
            }
            if !left.is_empty() {
                out::block(Stream::Out, "left out, signed alone:");
                for (id, name, why) in &left {
                    say_out(&format!("  {} {}: {}; queue it alone for its own signature", chitin::Shown::new(id), chitin::Shown::new(name), chitin::Shown::new(why)));
                }
            }
        }
        "node" => {
            match a.first().map(String::as_str) {
                Some("announce") => {
                    a.remove(0);
                    let id = opt(&mut a, "--id")?.ok_or_else(|| anyhow!("node announce --id NAME [--kind phobos|orthrus|planar|exe] [--tag T]... [--capability C]... [--gui]"))?;
                    let kind = opt(&mut a, "--kind")?.map(|k| praxis::place::NodeKind::parse(&k).ok_or_else(|| anyhow!("unknown node kind {}; phobos, orthrus, planar or exe", chitin::Shown::new(&k)))).transpose()?;
                    let tags = opts(&mut a, "--tag")?;
                    let caps = opts(&mut a, "--capability")?;
                    let gui = flag(&mut a, "--gui");
                    let n = ops::announce_node(&journal()?, &id, kind, tags, caps, gui)?;
                    if json {
                        return print_json(&n);
                    }
                    say_out(&format!("node {}: {}, {} GB, gui={}, tags {}, capabilities {}", chitin::Shown::new(&n.id), chitin::Shown::new(&format!("{} {} {}", n.os, n.os_version, n.arch)), n.mem_gb, n.has_gui_session, chitin::Shown::new(&format!("{:?}", n.tags)), chitin::Shown::new(&format!("{:?}", n.capabilities))));
                }
                Some("list") => {
                    let snap = Snapshot::from_events(&journal()?.load()?);
                    let nodes = snap.q_nodes(Page::first());
                    if json {
                        return print_json(&nodes);
                    }
                    for n in nodes {
                        say_out(&format!("{}  {}  {} GB  seen {}{}", chitin::Shown::new(&n.id), chitin::Shown::new(&format!("{} {} {}", n.os, n.os_version, n.arch)), n.mem_gb, chitin::Shown::new(&n.last_seen.to_string()), if n.online { "" } else { "  OFFLINE" }));
                    }
                }
                _ => bail!("node announce|list"),
            }
        }
        "node-serve" => {
            // The forced command on a node: `command="praxis node-serve",restrict` in authorized_keys.
            let node = std::env::var("PRAXIS_NODE").map_err(|_| anyhow!("PRAXIS_NODE must name this node"))?;
            let cfg = praxis::nodesync::ServeCfg { node, allow_secrets: std::env::var("PRAXIS_NO_SECRETS").is_err() };
            let j = journal()?;
            // Its answer goes out as NDJSON through boundary 2 (nodesync writes with out::json_line_to; out re-checks each line).
            out::with_ndjson_stdout(|w| praxis::nodesync::serve(&j, &cfg, &mut std::io::stdin().lock(), w))?;
        }
        "serve-starts" => {
            // One look, then exit. Started when chitin's jobs dir changes (a signature arrived), so it is event-driven.
            let node = std::env::var("PRAXIS_NODE").map_err(|_| anyhow!("PRAXIS_NODE must name this node: serve-starts starts only jobs signed to start on it"))?;
            let report = !flag(&mut a, "--no-report");
            let mut c = ctx(BTreeMap::new(), report, true)?;
            c.node_id = node.clone();
            c.starter.serve = Some(node.clone());
            let next = format!("when {} changes", c.chitin_jobs_dir.display());
            let look = ops::serve_starts(&journal()?, &c, &mut |stream, line| out::line(if stream == "err" { Stream::Err } else { Stream::Out }, &chitin::Shown::new(line)))?;
            for l in look.lines(&node, &next) {
                out::line(Stream::Err, &chitin::Shown::new(&l.replace('\t', "    ")));
            }
        }
        "sync-node" => {
            let target = opt(&mut a, "--target")?;
            let no_report = flag(&mut a, "--no-report");
            let request = opt(&mut a, "--request")?;
            let answer = opt(&mut a, "--answer")?;
            let say = opt(&mut a, "--say")?;
            let to = opt(&mut a, "--to")?;
            let seat = opt(&mut a, "--as")?.map(|s| chitin::acting_seat(&s, "--as")).transpose()?;
            let msg = opt(&mut a, "--msg")?;
            let usage = "sync-node <node> [--target HOST] [--no-report] | sync-node <node> --request push|pull | sync-node <node> --answer push|pull [--msg ID] | sync-node <node> --say push|pull --to SEAT [--as SEAT]";
            let node = a.first().ok_or_else(|| anyhow!(usage))?.clone();
            let halves = [&request, &answer, &say].iter().filter(|h| h.is_some()).count();
            if halves > 1 || (halves == 1 && target.is_some()) || (say.is_some() != to.is_some()) || (msg.is_some() && answer.is_none()) || (seat.is_some() && say.is_none()) {
                bail!("{usage}");
            }
            if let (Some(half), Some(to)) = (say.as_deref(), to.as_deref()) {
                // The request half carried by chitin: one say to the node's runner seat. Prints chitin's own line, which names
                // the message; `--answer <half> --msg <that id>` takes the runner's answer once it has acked done.
                let j = journal()?;
                let body = match half {
                    "push" => push_half(&j, &node)?,
                    "pull" => praxis::nodesync::pull_request(&j, &node)?,
                    _ => bail!("{usage}"),
                };
                let seat = seat.as_deref().or(chitin::REPORT_SEAT).ok_or_else(|| anyhow!("no seat to say as; pass --as"))?;
                out::line(Stream::Out, &chitin::Shown::new(&chitin::say_node(&home()?, seat, to, &node, half, &body)?));
                return Ok(());
            }
            if let Some(half) = request.as_deref() {
                // One half of a pass, for a carrier that is not a pipe: the bytes `node-serve` on <node> reads.
                let j = journal()?;
                let body = match half {
                    "push" => push_half(&j, &node)?,
                    "pull" => praxis::nodesync::pull_request(&j, &node)?,
                    _ => bail!("{usage}"),
                };
                // NDJSON written by out::json; through boundary 2 again at the sink (each JSON line re-escaped, losslessly).
                out::try_data(Stream::Out, &body)?;
                return Ok(());
            }
            let home = home()?;
            let ssh = chitin::resolve_tool("ssh", &home).ok_or_else(|| anyhow!("ssh was not found in the fixed tool dirs (set PRAXIS_SSH)"))?;
            let caller = caller_env();
            let mut env = BTreeMap::new();
            for k in ["HOME", "USER", "LOGNAME", "SSH_AUTH_SOCK"] {
                if let Some(v) = caller.get(k) {
                    env.insert(k.to_string(), v.clone());
                }
            }
            env.insert("PATH".into(), praxis::env::session_path(&home));
            let t = praxis::nodesync::SshTransport { program: ssh, target: target.unwrap_or_else(|| node.clone()), env };
            let j = journal()?;
            let rep = match answer.as_deref() {
                None => praxis::nodesync::sync_node(&j, &node, &t)?,
                // The other half: what `node-serve` on <node> wrote, on stdin. Finished runs are reported as in a full pass.
                Some(half) => {
                    use std::io::Read;
                    let mut bytes = vec![];
                    match msg.as_deref() {
                        // The runner's whole answer is the blob its done ack names; a reply say may have been cut.
                        Some(id) => bytes = chitin::node_answer(&home, id)?,
                        None => {
                            std::io::stdin().lock().read_to_end(&mut bytes)?;
                        }
                    }
                    let mut rep = praxis::nodesync::SyncReport::default();
                    match half {
                        "push" => (rep.push_accepted, rep.push_rejected) = praxis::nodesync::take_push_answer(&node, &bytes)?,
                        "pull" => rep.pulled = praxis::nodesync::take_pull_answer(&j, &node, &bytes)?,
                        _ => bail!("{usage}"),
                    }
                    rep
                }
            };
            let snap = Snapshot::from_events(&j.load()?);
            for run in rep.pulled.finished_runs() {
                let key = format!("report-{}", run.id);
                // No seat yet: nothing to send, and no per-pass line for every run (each run is reported once a seat exists).
                if no_report || chitin::REPORT_SEAT.is_none() {
                    continue;
                }
                match j.is_consumed(&key) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => {
                        say_err(&format!("praxis: run {}: not reported, the report ledger could not be read: {}", chitin::Shown::new(&run.id), chitin::Shown::new(&format!("{e:#}"))));
                        continue;
                    }
                }
                if let Some(job) = snap.job(&run.job) {
                    match chitin::report(&home, job, run) {
                        Ok(_) => {
                            j.consume(&key)?;
                        }
                        Err(e) => say_err(&format!("could not report run {} to {} over chitin ({}); it will be retried next pass", chitin::Shown::new(&run.id), chitin::Shown::new(&job.asker), chitin::Shown::new(&e.to_string()))),
                    }
                }
            }
            if json {
                return print_json(&serde_json::json!({ "dispatched": rep.dispatched, "kept": rep.kept, "pushed_events": rep.pushed_events, "push_accepted": rep.push_accepted, "push_rejected": rep.push_rejected, "pulled": rep.pulled.added.len(), "pull_duplicate": rep.pulled.duplicate, "pull_rejected": rep.pulled.rejected }));
            }
            let node = chitin::Shown::new(&node).to_string();
            for id in &rep.dispatched {
                say_out(&format!("{node}: dispatched {} (signed anywhere; the chooser picked {node})", chitin::Shown::new(id)));
            }
            for line in &rep.kept {
                say_out(&format!("{node}: {}", chitin::Shown::new(line)));
            }
            say_out(&format!("{node}: pushed {} events ({} accepted, {} rejected); pulled {} new ({} already had, {} rejected)", rep.pushed_events, rep.push_accepted, rep.push_rejected.len(), rep.pulled.added.len(), rep.pulled.duplicate, rep.pulled.rejected.len()));
            for r in rep.push_rejected.iter().chain(rep.pulled.rejected.iter()) {
                say_err(&format!("  rejected: {}", chitin::Shown::new(&r.to_string())));
            }
        }
        "sitting" => {
            if a.first().map(String::as_str) != Some("new") {
                bail!("sitting new --title T --asker SEAT");
            }
            let title = opt(&mut a, "--title")?.ok_or_else(|| anyhow!("--title"))?;
            let asker = opt(&mut a, "--asker")?.ok_or_else(|| anyhow!("--asker"))?;
            let s = ops::new_sitting(&journal()?, &title, &asker)?;
            out::line(Stream::Out, &chitin::Shown::new(&s.id));
        }
        "retire" => {
            let apply = flag(&mut a, "--apply");
            let dry = flag(&mut a, "--dry-run");
            let reason = opt(&mut a, "--reason")?;
            if apply || dry || (reason.is_none() && a.is_empty()) {
                // Imported scripts whose job has run for real: dry unless --apply.
                if apply && dry {
                    bail!("--dry-run or --apply, not both");
                }
                if reason.is_some() || !a.is_empty() {
                    bail!("--dry-run and --apply retire imported scripts; retiring a job is: praxis retire <id|name> --reason R");
                }
                let done = import::retire_scripts(&journal()?, None, apply)?;
                if done.is_empty() {
                    out::block(Stream::Out, "No imported script is waiting to be retired.");
                }
                for r in &done {
                    out::line(Stream::Out, &chitin::Shown::new(&r.line(apply)));
                }
                if !apply && done.iter().any(|r| r.kept.is_none()) {
                    out::block(Stream::Out, "dry run: nothing was moved. To move them:\npraxis retire --apply");
                }
                return Ok(());
            }
            let reason = reason.ok_or_else(|| anyhow!("--reason is required"))?;
            let by = chitin::resolve_seat(opt(&mut a, "--by")?, std::env::var("CHITIN_TITLE").ok(), "--by")?;
            let j = journal()?;
            let id = &job_id(&j, a.first().ok_or_else(|| anyhow!("retire <id|name> --reason R"))?)?;
            ops::retire(&j, id, &by, &reason)?;
            say_out(&format!("retired {}", chitin::Shown::new(id)));
        }
        "resume" => {
            let j = journal()?;
            let id = &job_id(&j, a.first().ok_or_else(|| anyhow!("resume <id|name>"))?)?;
            ops::resume(&j, id, &ctx(BTreeMap::new(), false, true)?)?;
            say_out(&format!("resumed {}", chitin::Shown::new(id)));
        }
        "query" => {
            let name = a.first().ok_or_else(|| anyhow!("query <name>"))?.clone();
            let skip = opt(&mut a, "--skip")?.map(|s| s.parse::<usize>()).transpose()?.unwrap_or(0);
            let param = a.get(1).cloned();
            let page = Page { skip, limit: 100 };
            let snap = Snapshot::from_events(&journal()?.load()?);
            let need = || param.clone().ok_or_else(|| anyhow!("{} needs a parameter", chitin::Shown::new(&name)));
            match name.as_str() {
                "waiting" => print_json(&snap.q_waiting(page))?,
                "awaiting-you" => print_json(&snap.q_awaiting_you(page))?,
                "sitting-steps" => print_json(&snap.q_sitting_steps(&need()?, page))?,
                "job-runs" => print_json(&snap.q_job_runs(&need()?, page))?,
                "recent-done" => print_json(&snap.q_recent_done(&need()?, page))?,
                "nodes" => print_json(&snap.q_nodes(page))?,
                "job-reports" => print_json(&snap.q_job_reports(&need()?, page))?,
                "misfits" => print_json(&snap.q_misfits(&need()?, page))?,
                _ => bail!("unknown query {}", chitin::Shown::new(&name)),
            }
        }
        "sync" => {
            let url = opt(&mut a, "--facto")?.or_else(|| std::env::var("FACTO_URL").ok()).unwrap_or_else(|| facto::DEFAULT_URL.into());
            let j = journal()?;
            let ev = j.load()?;
            let (v, e) = facto::sync(&url, &ev)?;
            say_out(&format!("graph {}: {v} vertices, {e} edges at {}", facto::GRAPH, chitin::Shown::new(&url)));
        }
        "import-fleet-run" => {
            let declared = flag(&mut a, "--declared");
            // A fleet-decisions folder is always named; without --declared the default is fleet-run's pending jobs.
            let dir = match a.first() {
                Some(d) => PathBuf::from(d),
                None if declared => bail!("import-fleet-run DIR --declared names the folder"),
                None => PathBuf::from(home().unwrap_or_default()).join(".local/state/fleet-run/pending"),
            };
            let names = praxis::name::load(&praxis::name::spec_path(&home()?)).map_err(|e| anyhow!("{}", chitin::Shown::new(&e)))?;
            let (jobs, skipped) = if declared { import::import_declared(&journal()?, &dir, &names)? } else { import::import_dir(&journal()?, &dir, &names)? };
            for j in &jobs {
                let version = j.supersedes.as_ref().map(|old| format!(", a new version replacing job {}", chitin::Shown::new(old))).unwrap_or_default();
                say_out(&format!("imported {}  {}  {}  (asker {}{version})", chitin::Shown::new(&j.id), chitin::Shown::new(&j.name), chitin::Shown::new(&j.title), chitin::Shown::new(&j.asker)));
            }
            for s in skipped {
                say_out(&format!("skipped {}", chitin::Shown::new(&s.to_string())));
            }
            say_out(&format!("{} imported. They are unclassified (boundary session) and need a signature before they run.", jobs.len()));
        }
        other => {
            out::block(Stream::Err, USAGE);
            bail!("unknown command {}", chitin::Shown::new(other))
        }
    }
    Ok(())
}

