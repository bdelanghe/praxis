//! The verbs: queue, run, retire, resume. Each appends facts to the journal; none edits one.
use crate::approval::{self, Refusal};
use crate::chitin::{self, Shown};
use crate::clock;
use crate::digest::sha256_hex;
use crate::fold::Snapshot;
use crate::journal::{Event, Journal};
use crate::model::{default_boundary, Boundary, InputSpec, Job, Manifest, Mode, Mount, Run, RunStart, Sitting, SittingRef, Starter, State};
use crate::run::{self, RunRequest};
use crate::secrets::{self, SecretSource};
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub fn new_id(seed: &str) -> String {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    sha256_hex(format!("{seed}|{nanos}|{}", std::process::id()).as_bytes())[..12].to_string()
}

#[derive(Default, Clone)]
pub struct QueueSpec {
    /// Required: the job's declared name (fleet:job-name/1).
    pub name: String,
    pub title: String,
    pub why: String,
    pub asker: String,
    pub kind: String,
    pub boundary: Option<Boundary>,
    pub reason: Option<String>,
    pub flake: Option<String>,
    pub path: Vec<String>,
    pub vars: BTreeMap<String, String>,
    pub network: bool,
    pub mounts: Vec<Mount>,
    pub secrets: Vec<String>,
    pub inputs: Vec<InputSpec>,
    pub effect: String,
    pub undo: Option<String>,
    pub undo_script: Option<Vec<u8>>,
    pub timeout_secs: Option<u64>,
    pub target: Option<String>,
    pub runs_on: Option<String>,
    /// The job may use Bobby's key through his ssh agent (the socket only). Signed; off unless asked for.
    pub agent: bool,
    /// The node whose `praxis serve-starts` pass starts the job once Bobby has signed it (from his phone). Signed.
    pub start_on_sign: Option<String>,
    pub requires: Option<crate::model::Requires>,
    pub data: Option<crate::model::DataEstimate>,
    pub script: Option<Vec<u8>>,
    pub hands: Option<String>,
    pub sitting: Option<SittingRef>,
    /// The script honors PRAXIS_MODE=dry (see `Manifest::dry_mode`).
    pub dry_mode: bool,
    /// The earlier version this job replaces (a changed imported script; see `import::import_declared`).
    pub supersedes: Option<String>,
    /// The script's own arguments (see `Manifest::args`).
    pub args: Vec<String>,
}

pub fn new_sitting(j: &Journal, title: &str, asker: &str) -> Result<Sitting> {
    if title.trim().is_empty() || asker.trim().is_empty() {
        bail!("a sitting has a title and an asker");
    }
    let asker = chitin::acting_seat(asker, "--asker")?;
    let s = Sitting { id: new_id(&format!("sitting|{title}")), title: title.into(), asker, created_at: clock::now_iso() };
    j.append(&Event::SittingQueued { at: clock::now_iso(), sitting: s.clone() })?;
    Ok(s)
}

/// Validates, stores the script, and records the job as waiting. Nothing is signed or run.
pub fn queue(j: &Journal, spec: QueueSpec, names: &crate::name::Spec) -> Result<Job> {
    chitin::acting_seat(&spec.asker, "--asker")?;
    let boundary = match spec.boundary {
        Some(b) => b,
        None => default_boundary(&spec.kind).ok_or_else(|| anyhow!("unknown kind \"{}\"", Shown::line(&spec.kind, 80)))?,
    };
    let script_sha256 = match &spec.script {
        Some(s) if !s.is_empty() => Some(j.put_blob(s)?),
        Some(_) => bail!("the script is empty"),
        None => None,
    };
    let undo_script_sha256 = match &spec.undo_script {
        Some(s) => Some(j.put_blob(s)?),
        None => None,
    };
    let snap = Snapshot::from_events(&j.load()?);
    // The refusal quotes the unchecked name: outside text.
    names.check(&spec.name).map_err(|e| anyhow!("{}", Shown::new(&e)))?;
    // No dupes: one open job per name. A new version of a job waits until the open one is done or retired.
    if let Some(held) = snap.open_named(&spec.name).first() {
        bail!("job name {} is held by open job {} ({}); retire it first (praxis retire {} --reason ...) or let it finish", spec.name, held.id, snap.state_of(&held.id).as_str(), held.id);
    }
    if let Some(r) = &spec.sitting {
        if snap.sitting(&r.id).is_none() {
            bail!("no sitting {}", Shown::line(&r.id, 80));
        }
    }
    // A seat has no deadline unless one is given (and then validation refuses it); every other kind gets 10 minutes.
    let timeout_secs = spec.timeout_secs.unwrap_or(if spec.kind == crate::model::SEAT_KIND { 0 } else { 600 });
    let job = Job {
        id: new_id(&format!("{}|{}", spec.title, script_sha256.as_deref().unwrap_or("hands"))),
        name: spec.name,
        title: spec.title,
        why: spec.why,
        asker: spec.asker,
        kind: spec.kind,
        created_at: clock::now_iso(),
        script_sha256,
        hands: spec.hands,
        manifest: Manifest {
            boundary,
            reason: spec.reason,
            flake: spec.flake,
            path: spec.path,
            vars: spec.vars,
            network: spec.network,
            mounts: spec.mounts,
            secrets: spec.secrets,
            inputs: spec.inputs,
            effect: spec.effect,
            undo: spec.undo,
            undo_script_sha256,
            timeout_secs,
            target: spec.target,
            requires: spec.requires,
            data: spec.data,
            runs_on: spec.runs_on,
            dry_mode: spec.dry_mode,
            args: spec.args,
            agent: spec.agent,
            start_on_sign: spec.start_on_sign,
        },
        sitting: spec.sitting,
        supersedes: spec.supersedes,
    };
    job.validate().map_err(|e| anyhow!(e))?;
    let at = clock::now_iso();
    j.append(&Event::JobQueued { at: at.clone(), job: job.clone() })?;
    j.append(&Event::StateSet { at, target: job.id.clone(), state: State::Waiting, by: job.asker.clone(), reason: "queued".into() })?;
    advance_sitting(j, &job)?;
    Ok(job)
}

/// A hands step whose earlier steps are all done or retired (a standalone one has none) is Bobby's turn.
fn advance_sitting(j: &Journal, just_changed: &Job) -> Result<()> {
    let snap = Snapshot::from_events(&j.load()?);
    let Some(r) = &just_changed.sitting else {
        if just_changed.hands.is_some() && snap.state_of(&just_changed.id) == State::Waiting {
            set(j, &just_changed.id, State::AwaitingHands, "praxis", "waiting for Bobby")?;
        }
        return Ok(());
    };
    let steps = snap.steps(&r.id);
    for (i, s) in steps.iter().enumerate() {
        if snap.state_of(&s.id) != State::Waiting || s.hands.is_none() {
            continue;
        }
        if steps[..i].iter().all(|p| matches!(snap.state_of(&p.id), State::Done | State::Retired)) {
            j.append(&Event::StateSet { at: clock::now_iso(), target: s.id.clone(), state: State::AwaitingHands, by: "praxis".into(), reason: "waiting for Bobby".into() })?;
        }
    }
    Ok(())
}

/// Gathers queued jobs for one signature (`approval::Batch`): each must still be waiting for a start (or failed,
/// to run again). The safe ones are batched; the ones that widen are left out and named with their reasons.
/// Nothing is recorded: the batch is the text Bobby signs, and each job is still gated and used up on its own.
pub fn queue_batch(j: &Journal, ids: &[String]) -> Result<approval::Batch> {
    let snap = Snapshot::from_events(&j.load()?);
    let mut jobs = vec![];
    for id in ids {
        let job = snap.job(id).ok_or_else(|| anyhow!("no job {}", Shown::line(id, 80)))?;
        match snap.state_of(id) {
            State::Waiting | State::Failed | State::AwaitingHands => {}
            other => bail!(
                "job {} is {}; only a job still to be started is signed",
                Shown::line(id, 80),
                other.as_str()
            ),
        }
        jobs.push(job.clone());
    }
    approval::Batch::of(&jobs).map_err(|e| anyhow!(e))
}

pub fn retire(j: &Journal, id: &str, by: &str, reason: &str) -> Result<()> {
    if reason.trim().is_empty() {
        bail!("retiring says why");
    }
    chitin::acting_seat(by, "--by")?;
    let snap = Snapshot::from_events(&j.load()?);
    if snap.job(id).is_none() && snap.sitting(id).is_none() {
        bail!("no job or sitting {}", Shown::line(id, 80));
    }
    if snap.job(id).map_or(false, |_| snap.state_of(id) == State::Retired) {
        bail!("{} is already retired", Shown::line(id, 80));
    }
    j.append(&Event::StateSet { at: clock::now_iso(), target: id.into(), state: State::Retired, by: by.into(), reason: reason.into() })?;
    // A retired step no longer holds up the hands step after it.
    match snap.job(id) {
        Some(job) if job.sitting.is_some() => advance_sitting(j, job),
        _ => Ok(()),
    }
}

/// What `show` says about an id, always something: a job, a sitting, a tombstone, or "no such".
pub fn describe(snap: &Snapshot, id: &str) -> String {
    if let Some(j) = snap.job(id) {
        let st = snap.state_of(id);
        let note = snap.state_note(id).map(|(at, by, why)| format!(" ({} by {}: {})", Shown::new(&at), Shown::new(&by), Shown::new(&why))).unwrap_or_default();
        return format!("job {id} \"{}\": {}{note}", Shown::new(&j.title), st.as_str());
    }
    if let Some(s) = snap.sitting(id) {
        return format!("sitting {} \"{}\": {}", Shown::line(id, 80), Shown::new(&s.title), snap.sitting_state(id).as_str());
    }
    format!("no job or sitting {}", Shown::line(id, 80))
}

/// The review of a job's fields: every part of the manifest that `Job::digest` binds, so nothing is signed unseen.
/// (The script and the undo script are printed after it by `show`.) Each row is one `Shown` line, so a newline in a
/// field (a `requires` or `data` value, a why) is escaped in its row; the rows join with `Shown::join_lines`, and the
/// empty last line keeps the trailing newline the review has always ended with.
pub fn review(job: &Job) -> Shown {
    let m = &job.manifest;
    let list = |v: Vec<String>, none: &str| if v.is_empty() { none.to_string() } else { v.join(", ") };
    let mut rows: Vec<(&str, String)> = vec![("name", if job.name.is_empty() { "(none: queued before names)".into() } else { job.name.clone() }), ("from", job.asker.clone()), ("why", job.why.clone()), ("kind", job.kind.clone())];
    rows.push(("boundary", format!("{}{}", m.boundary.as_str(), m.reason.as_ref().map(|r| format!("  (why: {r})")).unwrap_or_default())));
    if let Some(t) = &m.target {
        rows.push(("target", t.clone()));
    }
    rows.push(("runs on", m.runs_on.clone().unwrap_or_else(|| "the node it was queued on".into())));
    rows.push(("network", if m.network { "yes" } else { "no" }.into()));
    rows.push(("mounts", list(m.mounts.iter().map(|x| format!("{}:{}", if x.rw { "rw" } else { "ro" }, x.path)).collect(), "none")));
    rows.push(("path", if m.path.is_empty() { "(the fixed session PATH)".into() } else { m.path.join(":") }));
    rows.push(("vars", list(m.vars.iter().map(|(k, v)| format!("{k}={v}")).collect(), "none")));
    rows.push(("secrets", list(m.secrets.clone(), "none")));
    rows.push(("agent", if m.agent { "yes: Bobby's ssh agent socket is passed in (his key stays in the agent)" } else { "no" }.into()));
    // The verb that starts it for real (`approval::Verb::for_job`), the one its sign line names too.
    rows.push(("starts", match approval::Verb::for_job(job) {
        approval::Verb::Serve(n) => format!("when Bobby signs: praxis serve-starts on {n} starts it, with nobody at a terminal"),
        approval::Verb::Resume => format!("after Bobby does the hands step, by Bobby at a terminal ({})", approval::Verb::Resume.command(&job.id)),
        v => format!("by Bobby at a terminal ({})", v.command(&job.id)),
    }));
    let w = crate::widening::widenings(job);
    rows.push(("widens", if w.is_empty() { "nothing: it may share one signature with other safe jobs (praxis queue-batch)".into() } else { format!("{}; signed alone", crate::widening::reasons(&w)) }));
    rows.push(("inputs", list(m.inputs.iter().map(|i| format!("{}:{}", i.name, format!("{:?}", i.kind).to_lowercase())).collect(), "none")));
    rows.push(("timeout", if m.timeout_secs == 0 { "none: a seat runs until stopped and starts again after it exits".into() } else { format!("{}s", m.timeout_secs) }));
    if !m.args.is_empty() {
        rows.push(("arguments", m.args.iter().map(|x| format!("{x:?}")).collect::<Vec<_>>().join(" ")));
    }
    rows.push(("dry mode", if m.dry_mode { "yes: run with PRAXIS_MODE=dry it changes nothing" } else { "no: a dry run does not run this script" }.into()));
    if let Some(r) = &m.requires {
        rows.push(("requires", serde_json::to_string(r).unwrap_or_default()));
    }
    if let Some(d) = &m.data {
        rows.push(("data", serde_json::to_string(d).unwrap_or_default()));
    }
    if let Some(f) = &m.flake {
        rows.push(("flake", f.clone()));
    }
    rows.push(("effect", m.effect.clone()));
    rows.push(("undo", match (&m.undo, &m.undo_script_sha256) {
        (Some(u), Some(_)) => format!("{u}  (and the undo script below)"),
        (Some(u), None) => u.clone(),
        (None, _) => "(the undo script below)".into(),
    }));
    rows.push(("digest", format!("sha256:{}", job.digest())));
    let mut lines: Vec<Shown> = rows.iter().map(|(k, v)| Shown::new(&format!("{:<10} {}", format!("{k}:"), v))).collect();
    lines.push(Shown::default());
    Shown::join_lines(&lines)
}

pub struct RunCtx {
    pub home: String,
    pub caller_env: BTreeMap<String, String>,
    pub inputs: BTreeMap<String, String>,
    pub chitin_jobs_dir: PathBuf,
    pub interpreter: String,
    pub report: bool,
    /// Where named secret items come from (1Password in production). Asked only after a job is approved.
    pub secret_source: Box<dyn SecretSource>,
    /// Who is starting this run (`approval::this_start` in production). An approval is used only by the start it names.
    pub starter: Starter,
    /// This machine's node id, recorded on every execution report.
    pub node_id: String,
    /// `--apply`: do the job's effect. Without it the run is dry (see `run_job`).
    pub apply: bool,
    /// The id a detached start already printed (`praxis run`); the run records under it.
    pub run_id: Option<String>,
    /// start-run.sh's run records (crate::live::runs_dir): the gate refuses a name one of them is running.
    pub runs_dir: PathBuf,
    /// Read-only jobs and classes (`PRAXIS_POLICY`); None where no policy file is named, so every job stays a
    /// bobby job, exactly as before classes existed.
    pub policy: Option<crate::policy::Policy>,
}

impl RunCtx {
    pub fn mode(&self) -> Mode {
        if self.apply { Mode::Apply } else { Mode::Dry }
    }
}

/// A word the shell passes through unchanged, else the word in single quotes.
pub fn shell_word(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// One word of a command line praxis prints for a person to paste (the apply hint), such that bash and zsh read it back
/// as exactly the bytes of `s`. The input is never rewritten (Codex on 66c9557: the hint used to put a literal
/// `\u{FE0F}` where the input had U+FE0F, so the pasted apply got a different input from the dry run).
///
/// A word with no character that needs it is `shell_word` (bare, or in single quotes). A word with any character for
/// which `chitin::hidden` is true (Cc, Cf, U+2028/2029, Default_Ignorable: a newline and U+FE0F among them), a single
/// or double quote, or a backslash is printed in bash's ANSI-C quoting `$'…'`:
/// - raw: printable ASCII (U+0020 to U+007E) except `'` and `\`;
/// - `'` is written `\'`, `\` is written `\\`, a newline is written `\n`;
/// - every other character (each hidden one, and each non-ASCII one, visible or not) is written as its UTF-8 bytes,
///   each as `\xHH` with exactly two uppercase hex digits.
/// So the quoted word is pure printable ASCII: no hidden character reaches the terminal, and none is changed. bash 3.2
/// (macOS's /bin/bash) has no `\u` in `$'…'` but decodes `\xHH` to the byte HH, so it reads back the same bytes; zsh
/// and newer bash do the same.
pub fn paste_word(s: &str) -> String {
    if !s.chars().any(|c| chitin::hidden(c) || c == '\'' || c == '"' || c == '\\' || c == '\n') {
        return shell_word(s);
    }
    let mut out = String::from("$'");
    for c in s.chars() {
        match c {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            ' '..='~' => out.push(c),
            _ => {
                let mut b = [0u8; 4];
                for byte in c.encode_utf8(&mut b).bytes() {
                    out.push_str(&format!("\\x{byte:02X}"));
                }
            }
        }
    }
    out.push('\'');
    out
}

/// The exact line that applies what a dry run just showed: the job by its name when the name means this job
/// (`Snapshot::job_named`), else by its id, with the same inputs.
pub fn apply_line(snap: &Snapshot, job: &Job, inputs: &BTreeMap<String, String>) -> String {
    run_line(snap, job, true, inputs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

/// The command a run was started with, for its registration: as `apply_line`, with input values blanked.
pub fn start_command(snap: &Snapshot, job: &Job, apply: bool, inputs: &BTreeMap<String, String>) -> String {
    run_line(snap, job, apply, inputs.keys().map(|k| (k.as_str(), "<input>")))
}

fn run_line<'a>(snap: &Snapshot, job: &Job, apply: bool, inputs: impl Iterator<Item = (&'a str, &'a str)>) -> String {
    let named = !job.name.is_empty() && snap.job_named(&job.name).map_or(false, |x| x.id == job.id);
    let mut line = format!("praxis run {}{}", if named { &job.name } else { &job.id }, if apply { " --apply" } else { "" });
    for (k, v) in inputs {
        line.push_str(&format!(" --input {}", paste_word(&format!("{k}={v}"))));
    }
    line
}

/// Who started a run: the seat (CHITIN_TITLE), else `user:<login>`. A login name is never taken for a seat.
/// CHITIN_TITLE=bobby is refused like any caller-supplied "bobby" (`chitin::acting_seat`).
pub fn owner_of(env: &BTreeMap<String, String>) -> Result<String> {
    let get = |k: &str| env.get(k).filter(|v| !v.trim().is_empty()).cloned();
    if let Some(seat) = get("CHITIN_TITLE") {
        return chitin::acting_seat(&seat, "CHITIN_TITLE");
    }
    Ok(get("USER").or_else(|| get("LOGNAME")).map(|u| format!("user:{u}")).unwrap_or_else(|| "unknown".into()))
}

/// May `me` (`owner_of` the caller) stop a run that `owner` started? Its owner may, and so may the login a record names
/// without `user:`, as start-run.sh writes it and praxis once did. No seat name matches that way: none has a colon.
fn may_stop(me: &str, owner: &str) -> bool {
    me == owner || me == format!("user:{owner}")
}

/// The start lock, `<state>/start.lock`: an exclusive flock held from a run's last gate until it is registered
/// (`run_job`), so the checks that read the record (one live run per name, one heavy job at a time, the job's state)
/// and the writes that make a run live happen as one step. Released when the returned file is dropped, or when the
/// process ends. For start-run.sh to be held off too, it must hold the same file (flock) from its `praxis live`
/// check until its own record is written; that change is in start-run.sh, not here.
pub fn start_lock(j: &Journal) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let p = j.dir().join("start.lock");
    let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&p).map_err(|e| anyhow!("open {}: {}", Shown::new(&p.display().to_string()), Shown::new(&e.to_string())))?;
    f.lock().map_err(|e| anyhow!("lock {}: {}", Shown::new(&p.display().to_string()), Shown::new(&e.to_string())))?;
    Ok(f)
}

/// The start ticket a foreground `praxis run --apply` hands the detached run it starts, on that run's stdin (never
/// in argv or the environment, which other processes can read): the run id, the job and its digest, its boundary,
/// and a digest of its inputs, as the foreground checked them (`check_start`). The detached run (`praxis __run`)
/// refuses to run without the ticket that matches (`check_detached_start_ticket`). This is how the foreground
/// start's checks reach the detached run, which has no terminal of its own.
/// The ticket is `approval::StartTicket`: it also names the approval and the start that checked it, and is issued
/// once, by this start, only when the signature passes for it now (`start_plan`, then `approval::issue_start_ticket`).
pub fn detached_start_ticket(j: &Journal, job: &Job, inputs: &BTreeMap<String, String>, run_id: &str, ctx: &RunCtx) -> Result<String> {
    let intents = approval::find_intents(&ctx.chitin_jobs_dir, &job.id).map_err(|e| anyhow!("{e}"))?;
    let snap = Snapshot::from_events(&j.load()?);
    let now = clock::now_secs();
    // Picked as every start picks: `start_plan` for this verb, `praxis run --apply`, by this start.
    let i = approval::first_admitted(&intents, &mut |i: &approval::Intent| start_plan(j, &snap, ctx, job, &approval::Verb::RunApply, &ctx.starter, i, now).admitted).map_err(|e| anyhow!("{e}"))?;
    let t = approval::issue_start_ticket(job, inputs, run_id, &i, j, &ctx.starter).map_err(|e| anyhow!("{e}"))?;
    Ok(serde_json::to_string(&t)?)
}

/// What a start ticket must say about the run it starts: the run, the job as it is now, its boundary and the inputs.
/// Fails closed when the inputs cannot be digested (`approval::inputs_digest`).
fn start_ticket_fields(job: &Job, inputs: &BTreeMap<String, String>, run_id: &str) -> Result<serde_json::Value> {
    let inputs = approval::inputs_digest(inputs).map_err(|e| anyhow!("{e}"))?;
    Ok(serde_json::json!({ "run": run_id, "job": job.id, "digest": job.digest(), "boundary": job.manifest.boundary.as_str(), "inputs": inputs }))
}

/// The detached run's side of `detached_start_ticket`: the ticket it was handed must name this run, this job as it
/// is now, its boundary and these inputs. A run started any other way, or for anything else, is refused.
/// Then the ticket must be the one a terminal start issued, not used before (`approval::starter_for_detached_run`);
/// its start is the one the detached run checks the signature with, in place of its own, which has no terminal.
pub fn check_detached_start_ticket(j: &Journal, id: &str, inputs: &BTreeMap<String, String>, run_id: &str, ticket: &str) -> Result<Starter> {
    let snap = Snapshot::from_events(&j.load()?);
    let job = snap.job(id).ok_or_else(|| anyhow!("no job {}", Shown::line(id, 80)))?;
    let want = start_ticket_fields(job, inputs, run_id)?;
    let got = match serde_json::from_str::<serde_json::Value>(ticket.trim()) {
        Ok(got) if want.as_object().is_some_and(|w| w.iter().all(|(k, v)| got.get(k) == Some(v))) => got,
        Ok(_) => bail!("START: run {} was handed a start ticket for another run, job, digest, boundary or inputs; nothing was run", Shown::line(run_id, 80)),
        Err(_) => bail!("START: run {} was not handed a start ticket; a detached run starts only from praxis run --apply in the foreground; nothing was run", Shown::line(run_id, 80)),
    };
    let t: approval::StartTicket = serde_json::from_value(got).map_err(|_| anyhow!("{}", Refusal::Ticket(format!("run {}: the start ticket names no approval or start", Shown::line(run_id, 80)).into())))?;
    approval::starter_for_detached_run(&t, job, inputs, run_id, j).map_err(|e| anyhow!("{e}"))
}

/// Where a detached run's output goes while it runs.
pub fn run_log_path(j: &Journal, run_id: &str) -> PathBuf {
    j.dir().join("runs").join(format!("{run_id}.log"))
}

// A plain libc call, declared here rather than pulling in a crate.
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Is process `pid` still there? Signal 0 checks without sending anything; only "no such process" (ESRCH, 3 on
/// Linux and macOS) means gone, so a process we may not signal still counts as alive.
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: kill(2) takes plain integers and touches no memory of ours.
    let r = unsafe { kill(pid as i32, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(3)
}

/// A run that started on `node` and whose process is gone without recording its end is marked stale: its end
/// is recorded ("stale: ..."), and a job its apply left Running is set Failed so it can be run again. Returns the
/// ids it marked. (A pid reused by another process keeps a run open; nothing here can tell them apart.)
pub fn mark_stale(j: &Journal, node: &str) -> Result<Vec<String>> {
    let snap = Snapshot::from_events(&j.load()?);
    let mut marked = vec![];
    for s in snap.open_starts() {
        if s.node != node || pid_alive(s.pid) {
            continue;
        }
        // It may have recorded its end just now, as it exited.
        if Snapshot::from_events(&j.load()?).run_end(&s.id).is_some() {
            continue;
        }
        end_open_run(j, s, format!("stale: its process (pid {}) is gone and never recorded an end", s.pid), "went stale")?;
        marked.push(s.id.clone());
    }
    Ok(marked)
}

/// Records the end of a started run whose process can no longer record it, and sets a job its apply left Running
/// to Failed so it can be run again.
fn end_open_run(j: &Journal, s: &RunStart, summary: String, what: &str) -> Result<()> {
    let run = Run { id: s.id.clone(), job: s.job.clone(), name: s.name.clone(), started_at: s.started_at.clone(), ended_at: clock::now_iso(), exit: None, signal: None, spawn_error: None, boundary_used: s.boundary, env_digest: String::new(), output_digest: sha256_hex(b""), output_bytes: 0, approval: None, summary, dry: s.dry, started_by: None };
    j.append(&Event::RunRecorded { at: clock::now_iso(), run })?;
    if !s.dry && Snapshot::from_events(&j.load()?).state_of(&s.job) == State::Running {
        set(j, &s.job, State::Failed, "praxis", &format!("run {} {what}", s.id))?;
    }
    Ok(())
}

/// The run `key` names: a run id, else the newest run of that name (or job id). With `open_only`, only a run with
/// no end on the record counts for a name.
pub fn find_start<'a>(snap: &'a Snapshot, key: &str, open_only: bool) -> Option<&'a RunStart> {
    snap.starts.iter().rev().find(|s| s.id == key).or_else(|| snap.starts.iter().rev().filter(|s| !open_only || snap.run_end(&s.id).is_none()).find(|s| s.name == key || s.job == key))
}

/// A run id `praxis run --apply` just printed may not be registered yet: the started run checks its signature
/// first. Its log file is already there, so wait up to 5 s for its start, or for the refusal it recorded instead.
fn await_registration(j: &Journal, key: &str) -> Result<()> {
    if !run_log_path(j, key).exists() {
        return Ok(());
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let snap = Snapshot::from_events(&j.load()?);
        if snap.starts.iter().any(|s| s.id == key) {
            return Ok(());
        }
        if let Some(r) = snap.run_end(key) {
            bail!("run {} never started: {}", Shown::line(key, 80), Shown::new(&r.summary));
        }
        if std::time::Instant::now() > until {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Run `id`'s line from the run list.
pub fn run_line_of(j: &Journal, id: &str) -> Result<String> {
    let snap = Snapshot::from_events(&j.load()?);
    let mut row = snap.run_row(id).ok_or_else(|| anyhow!("run {} is not on the record", Shown::line(id, 80)))?;
    row.last_line = last_line(j, &snap, &row);
    Ok(run_list_line(&row))
}

/// Stops run `key` (a run id, or the newest open run of that name). Only its owner may, the seat or user that
/// started it (`owner_of`), and only on the node it runs on. Its praxis process gets SIGTERM, kills the job's whole
/// process group and records the run as stopped. Waits up to 10 s for that and returns the run's line.
///
/// `key` may also be a legacy start-run.sh run (its record id, or the name of its newest open one, from
/// `runs_dir`): the same SIGTERM, but its state is never written here — `$RUNS_DIR` stays start-run.sh's own
/// record, read-only, exactly as `praxis runs` already treats it; job-name.sh records its own end once the
/// signal lands.
pub fn stop(j: &Journal, key: &str, node: &str, caller_env: &BTreeMap<String, String>, runs_dir: &std::path::Path) -> Result<String> {
    await_registration(j, key)?;
    let snap = Snapshot::from_events(&j.load()?);
    let s = match find_start(&snap, key, true) {
        Some(s) if snap.run_end(&s.id).is_none() => s.clone(),
        Some(s) => bail!("run {} has already ended: {}", Shown::line(&s.id, 80), run_line_of(j, &s.id)?),
        None => match find_start(&snap, key, false) {
            Some(s) => bail!("run {} has already ended: {}", Shown::line(&s.id, 80), run_line_of(j, &s.id)?),
            None => return stop_legacy(key, caller_env, runs_dir),
        },
    };
    let me = owner_of(caller_env)?;
    if !may_stop(&me, &s.owner) {
        bail!("only its owner may stop run {}: {} started it, and you are {}", Shown::line(&s.id, 80), Shown::line(&s.owner, 80), Shown::line(&me, 80));
    }
    if s.node != node {
        bail!("run {} runs on {}, not on this node ({}); stop it there", Shown::line(&s.id, 80), Shown::line(&s.node, 80), Shown::line(&node, 80));
    }
    if pid_alive(s.pid) {
        // SAFETY: kill(2) takes plain integers and touches no memory of ours.
        unsafe { kill(s.pid as i32, 15) };
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if Snapshot::from_events(&j.load()?).run_end(&s.id).is_some() {
            break;
        }
        if !pid_alive(s.pid) {
            // Gone before it could record its end (it was stopped before the job began): record it here.
            if Snapshot::from_events(&j.load()?).run_end(&s.id).is_none() {
                end_open_run(j, &s, format!("interrupted: stopped by {}; its process (pid {}) ended before it recorded an end", Shown::line(&me, 80), s.pid), "was stopped")?;
            }
            break;
        }
        if std::time::Instant::now() > until {
            bail!("sent SIGTERM to run {} (pid {}), but it has not ended after 10 s; check: praxis runs", Shown::line(&s.id, 80), s.pid);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    run_line_of(j, &s.id)
}

/// `follow`'s fallback for a key no Praxis-native run has: the newest legacy record matching it by id or
/// name, found again each pass (a name may still be running under a newer record than when this started).
fn follow_legacy(key: &str, runs_dir: &std::path::Path, out: &mut dyn FnMut(&str)) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let find = || -> Result<Option<crate::fold::RunRow>> {
        let rows = crate::live::legacy_rows(runs_dir)?;
        Ok(rows.iter().find(|r| r.id == key).or_else(|| rows.iter().find(|r| r.name == key)).cloned())
    };
    let row = find()?.ok_or_else(|| anyhow!("no run has the id or name \"{}\"; see praxis runs", Shown::line(key, 80)))?;
    if row.log.is_empty() {
        out("this run has no log file (start-run.sh did not record one); praxis log shows nothing for it");
    }
    let (mut at, mut partial) = (0u64, String::new());
    loop {
        let row = find()?.ok_or_else(|| anyhow!("run \"{}\"'s record is gone", Shown::line(key, 80)))?;
        let ended = row.state != crate::model::RunState::Running;
        if !row.log.is_empty() {
            // A log not written yet is waited for; a log that is there and cannot be read ends the follow with why,
            // never a quiet follow that reads as "no output".
            match std::fs::File::open(&row.log) {
                Ok(mut f) => {
                    let mut b = vec![];
                    f.seek(SeekFrom::Start(at)).and_then(|_| f.read_to_end(&mut b)).map_err(|e| anyhow!("run {}'s log {} could not be read: {e}", row.id, row.log))?;
                    at += b.len() as u64;
                    partial.push_str(&String::from_utf8_lossy(&b));
                    while let Some(i) = partial.find('\n') {
                        let line: String = partial.drain(..=i).collect();
                        out(line.trim_end_matches(['\n', '\r']));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => bail!("run {}'s log {} could not be read: {e}", row.id, row.log),
            }
        }
        if ended {
            if !partial.is_empty() {
                out(&partial);
            }
            return Ok(run_list_line(&row));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// `stop`'s fallback for a key no Praxis-native run has: the newest open legacy record matching it by id or
/// name. Sends SIGTERM and waits for job-name.sh's own record to show it ended; never writes `$RUNS_DIR` itself.
fn stop_legacy(key: &str, caller_env: &BTreeMap<String, String>, runs_dir: &std::path::Path) -> Result<String> {
    let rows = crate::live::legacy_rows(runs_dir)?;
    let row = rows
        .iter()
        .find(|r| r.id == key)
        .or_else(|| rows.iter().find(|r| r.name == key && r.state == crate::model::RunState::Running))
        .ok_or_else(|| anyhow!("no run has the id or name \"{}\"; see praxis runs", Shown::line(key, 80)))?;
    if row.state != crate::model::RunState::Running {
        bail!("run {} has already ended: {}", Shown::line(&row.id, 80), run_list_line(row));
    }
    let me = owner_of(caller_env)?;
    if !row.owner.is_empty() && !may_stop(&me, &row.owner) {
        bail!("only its owner may stop run {}: {} started it, and you are {}", Shown::line(&row.id, 80), Shown::line(&row.owner, 80), Shown::line(&me, 80));
    }
    let pid = row.pid.ok_or_else(|| anyhow!("run {} has no recorded pid to stop", Shown::line(&row.id, 80)))?;
    let id = row.id.clone();
    if pid_alive(pid) {
        // SAFETY: kill(2) takes plain integers and touches no memory of ours.
        unsafe { kill(pid as i32, 15) };
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let row = crate::live::legacy_rows(runs_dir)?.into_iter().find(|r| r.id == id);
        match &row {
            Some(r) if r.state != crate::model::RunState::Running => return Ok(run_list_line(r)),
            _ if !pid_alive(pid) => return Ok(format!("sent SIGTERM to run {} (pid {pid}); its process ended, waiting for job-name.sh to record it", Shown::line(&id, 80))),
            _ => {}
        }
        if std::time::Instant::now() > until {
            bail!("sent SIGTERM to run {} (pid {pid}), but it has not ended after 10 s; check: praxis runs", Shown::line(&id, 80));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Follows run `key` (a run id, else the newest run of that name): passes each line of its log to `out` as it
/// is written, until the run ends, then returns the run's line. A run on this node whose process is gone without
/// an end is marked stale, so following never waits for good on a dead run.
///
/// `key` may also be a legacy start-run.sh run (`runs_dir`): the same tail of its log, ended when its own
/// record says so (or its pid is gone); `$RUNS_DIR` is only ever read here, never written.
pub fn follow(j: &Journal, key: &str, node: &str, runs_dir: &std::path::Path, out: &mut dyn FnMut(&str)) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    await_registration(j, key)?;
    let snap = Snapshot::from_events(&j.load()?);
    let Some(s) = find_start(&snap, key, false).cloned() else {
        return follow_legacy(key, runs_dir, out);
    };
    if s.log.is_empty() {
        out("this run has no log file (it ran in a terminal); praxis log shows its output");
    }
    let (mut at, mut partial) = (0u64, String::new());
    loop {
        // Look for the end before reading, so every line written before it is read.
        let ended = Snapshot::from_events(&j.load()?).run_end(&s.id).is_some();
        // As in follow_legacy: a log not written yet (or none, a terminal run) is waited for; a log that is there and
        // cannot be read ends the follow with why, never a quiet follow that reads as "no output".
        match std::fs::File::open(&s.log) {
            Ok(mut f) => {
                let mut b = vec![];
                f.seek(SeekFrom::Start(at)).and_then(|_| f.read_to_end(&mut b)).map_err(|e| anyhow!("run {}'s log {} could not be read: {e}", s.id, s.log))?;
                at += b.len() as u64;
                partial.push_str(&String::from_utf8_lossy(&b));
                while let Some(i) = partial.find('\n') {
                    let line: String = partial.drain(..=i).collect();
                    out(line.trim_end_matches(['\n', '\r']));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => bail!("run {}'s log {} could not be read: {e}", s.id, s.log),
        }
        if ended {
            if !partial.is_empty() {
                out(&partial);
            }
            break;
        }
        if s.node == node && !pid_alive(s.pid) {
            mark_stale(j, node)?;
            continue;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    run_line_of(j, &s.id)
}

/// The run list, newest first: the source of truth for a run's state. Stale runs on this node are marked first,
/// so a run whose process is gone never shows as running. Merges in start-run.sh's legacy records
/// (`runs_dir`, `live::legacy_rows`, marked `source: "start-run"`) until the runner is retired.
pub fn runs(j: &Journal, node: &str, page: crate::fold::Page, runs_dir: &std::path::Path) -> Result<Vec<crate::fold::RunRow>> {
    mark_stale(j, node)?;
    let snap = Snapshot::from_events(&j.load()?);
    let mut all = snap.all_run_rows();
    all.extend(crate::live::legacy_rows(runs_dir)?);
    all.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    let mut rows = page.apply(all);
    for r in &mut rows {
        if r.source.is_empty() {
            r.last_line = last_line(j, &snap, r);
        } else if r.state == crate::model::RunState::Running {
            r.last_line = log_last_line(&r.log);
        }
    }
    Ok(rows)
}

/// How many rows `runs` would page over: Praxis's own plus the legacy ones at `runs_dir`.
pub fn run_count(j: &Journal, runs_dir: &std::path::Path) -> Result<usize> {
    let snap = Snapshot::from_events(&j.load()?);
    Ok(snap.run_count() + crate::live::legacy_rows(runs_dir)?.len())
}

/// `"; now: <its praxis runs line>"` for job `job`'s live run (its newest start without an end), else "". A refusal
/// because a job or name is already running ends with it, so starting again shows where the run is and what it last said.
pub fn now_line(j: &Journal, snap: &Snapshot, job: &str) -> String {
    let Some(start) = snap.starts.iter().rev().find(|s| s.job == job && snap.run_end(&s.id).is_none()) else { return String::new() };
    let Some(mut row) = snap.run_row(&start.id) else { return String::new() };
    row.last_line = last_line(j, snap, &row);
    // Joined with "; ", not a newline: it ends an error, and every printed error is one line (main.rs:455 escapes a
    // newline as `\u{000A}`).
    format!("; now: {}", run_list_line(&row))
}

/// A live run's newest log line; an ended run's newest line of output, else what its end says. One line,
/// control characters shown as text, cut at 160 characters.
fn last_line(j: &Journal, snap: &Snapshot, row: &crate::fold::RunRow) -> String {
    let line = match snap.run_end(&row.id) {
        None => log_last_line(&row.log),
        // An output blob that cannot be read says so; its summary is not put in its place as if it were the output.
        Some(run) if run.output_bytes > 0 => match j.get_blob(&run.output_digest) {
            Ok(b) => String::from_utf8_lossy(&b).lines().rev().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).find_map(|v| v["line"].as_str().filter(|s| !s.trim().is_empty()).map(String::from)).unwrap_or_else(|| run.summary.clone()),
            Err(e) => format!("its recorded output could not be read: {e:#}"),
        },
        Some(run) => run.summary.clone(),
    };
    // Escaped and cut with each escape kept or dropped whole, so a cut never leaves half a `\u{XXXX}`.
    Shown::cut(&line, 160).into_string()
}

/// A live run's newest non-empty log line, "no output yet" when it has no log or wrote nothing, and what went wrong when
/// its log is there and cannot be read (never "no output yet" for a log that could not be read).
fn log_last_line(path: &str) -> String {
    match tail_of(path) {
        Ok(Some(t)) => t.lines().rev().map(str::trim_end).find(|l| !l.is_empty()).map(String::from).unwrap_or_else(|| "no output yet".into()),
        Ok(None) => "no output yet".into(),
        Err(e) => e,
    }
}

/// The last 64 KiB of a file: None when there is no file (no path, or not written yet), Err with why when it is
/// there and cannot be read. A tail that does not start at offset 0 begins with its first whole line: the partial line
/// before the first newline is dropped, so the tail never starts inside a line (inside an escape such as `\u{202E}`
/// the log writer wrote, or inside a UTF-8 character). A tail with no newline at all is one line longer than 64 KiB,
/// and says that rather than show a piece of it or claim there is no output.
fn tail_of(path: &str) -> std::result::Result<Option<String>, String> {
    use std::io::{Read, Seek, SeekFrom};
    if path.is_empty() {
        return Ok(None);
    }
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("its log could not be read: {e}")),
    };
    let mut b = vec![];
    let start = f
        .metadata()
        .and_then(|m| f.seek(SeekFrom::Start(m.len().saturating_sub(TAIL_BYTES))))
        .and_then(|at| f.read_to_end(&mut b).map(|_| at))
        .map_err(|e| format!("its log could not be read: {e}"))?;
    if start > 0 {
        match b.iter().position(|&c| c == b'\n') {
            Some(nl) => {
                b.drain(..=nl);
            }
            None => return Ok(Some("(its last line is longer than 64 KiB; not shown)".into())),
        }
    }
    Ok(Some(String::from_utf8_lossy(&b).into_owned()))
}

/// How much of a live run's log `tail_of` reads.
const TAIL_BYTES: u64 = 64 * 1024;

/// One plain line per run, name first, for `praxis runs`: no table and no columns, so it reads the same to a
/// screen reader as on screen.
pub fn run_list_line(r: &crate::fold::RunRow) -> String {
    let state = match (r.state, r.exit) {
        (crate::model::RunState::Done, Some(c)) if c != 0 => format!("done, exit {c}"),
        (s, _) => s.as_str().to_string(),
    };
    let node = if r.node.is_empty() { "an unknown node" } else { r.node.as_str() };
    format!("{}: {state}, {}, on {} ({}), run {}; last line: {}", Shown::new(&r.name), if r.dry { "dry" } else { "apply" }, Shown::new(node), r.boundary.as_str(), Shown::new(&r.id), Shown::new(&r.last_line))
}

fn os_version() -> String {
    let v = if cfg!(target_os = "macos") {
        std::process::Command::new("/usr/bin/sw_vers").arg("-productVersion").env_clear().output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    } else {
        std::fs::read_to_string("/etc/os-release").ok().and_then(|s| s.lines().find_map(|l| l.strip_prefix("VERSION_ID=").map(|v| v.trim_matches('"').to_string())))
    };
    v.filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into())
}

/// Records what this machine is (a `Node` fact). The id is the stable name other things refer to
/// (the tailnet name); tags and capabilities are declared by hand, because a node cannot vouch for itself.
pub fn announce_node(j: &Journal, id: &str, kind: Option<crate::place::NodeKind>, tags: Vec<String>, capabilities: Vec<String>, has_gui_session: bool) -> Result<crate::report::Node> {
    let plain = |s: &str| !s.is_empty() && s.len() <= 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'));
    if !plain(id) {
        bail!("node id \"{}\" is not a plain name", Shown::line(id, 80));
    }
    if let Some(bad) = tags.iter().chain(capabilities.iter()).find(|s| !plain(s)) {
        bail!("\"{}\" is not a plain tag or capability name", Shown::line(bad, 80));
    }
    // 0 means "could not read it" (a sandboxed build, say); a requirement of min_mem_gb then fails closed.
    let mb = crate::report::mem_total_mb().unwrap_or(0);
    let node = crate::report::Node { id: id.into(), os: std::env::consts::OS.into(), os_version: os_version(), arch: std::env::consts::ARCH.into(), mem_gb: ((mb + 512) / 1024) as u32, tags, has_gui_session, capabilities, last_seen: clock::now_iso(), online: true, kind };
    j.append(&Event::NodeSeen { at: clock::now_iso(), node: node.clone() })?;
    Ok(node)
}

#[derive(Debug)]
pub struct RunResult {
    pub run: Run,
    pub report: Result<String, String>,
    /// For a dry run: the exact line that applies it (`apply_line`), to be printed last.
    pub apply_line: Option<String>,
    /// For a real run of an imported script's job: what became of the script (`import::retire_scripts`).
    pub script: Vec<String>,
}

/// `run_id`: the id a detached start already printed, so its refusal is found under it.
fn refused_run(job: &Job, why: &str, run_id: Option<&str>, starter: &Starter) -> Run {
    let now = clock::now_iso();
    Run { id: run_id.map(String::from).unwrap_or_else(|| new_id(&format!("refused|{}", job.id))), job: job.id.clone(), name: job.name.clone(), started_at: now.clone(), ended_at: now, exit: None, signal: None, spawn_error: None, boundary_used: job.manifest.boundary, env_digest: String::new(), output_digest: sha256_hex(b""), output_bytes: 0, approval: None, summary: format!("refused: {}", Shown::new(why)), dry: false, started_by: Some(starter.clone()) }
}

fn set(j: &Journal, id: &str, st: State, by: &str, reason: &str) -> Result<()> {
    j.append(&Event::StateSet { at: clock::now_iso(), target: id.into(), state: st, by: by.into(), reason: reason.into() })
}

/// Whether job `id`'s own state lets any start begin now: it is not retired, done or running, its sitting is not
/// retired, and no earlier step of its sitting is still open. The run and resume gate (`gate`, so every real start)
/// and `praxis show` (`sign_state`) both ask this one check, so show never names a start the gate refuses on the
/// job's state.
fn job_startable(j: &Journal, snap: &Snapshot, id: &str) -> Result<()> {
    let job = snap.job(id).ok_or_else(|| anyhow!("no job {}", Shown::line(id, 80)))?;
    match snap.state_of(id) {
        State::Retired => bail!("{}", describe(snap, id)),
        State::Done => bail!("job {} is already done", Shown::line(id, 80)),
        State::Running => bail!("job {} is already running{}", Shown::line(id, 80), now_line(j, snap, id)),
        State::Waiting | State::Failed | State::AwaitingHands => {}
    }
    if let Some(r) = &job.sitting {
        // Retiring a sitting withdraws all of it: the fact is on the sitting's id, not on each step.
        if snap.state_of(&r.id) == State::Retired {
            let note = snap.state_note(&r.id).map(|(at, by, why)| format!(" ({} by {}: {})", Shown::new(&at), Shown::new(&by), Shown::new(&why))).unwrap_or_default();
            bail!("job {} is a step of sitting {}, which was retired{note}", Shown::line(id, 80), Shown::line(&r.id, 80));
        }
        if let Some(prior) = snap.steps(&r.id).into_iter().find(|s| s.sitting.as_ref().map_or(false, |x| x.ord < r.ord) && !matches!(snap.state_of(&s.id), State::Done | State::Retired)) {
            bail!("step {} of the sitting waits for earlier step {} ({})", r.ord, prior.sitting.as_ref().map_or(0, |x| x.ord), Shown::new(&prior.title));
        }
    }
    Ok(())
}

/// Common gate for `run` and `resume`: the job exists, its state lets a start begin (`job_startable`: not retired or
/// finished, its sitting not retired, next in its sitting), and it is signed. It picks the approval; the caller uses
/// it up.
fn gate(j: &Journal, snap: &Snapshot, id: &str, ctx: &RunCtx, want_hands: bool, mode: Mode) -> Result<(Job, approval::Intent)> {
    let job = snap.job(id).cloned().ok_or_else(|| anyhow!("no job {}", Shown::line(id, 80)))?;
    job_startable(j, snap, id)?;
    // fleet:job-name/1: one live run per name, Praxis's or start-run.sh's (crate::live, the check both ask), and no
    // start of either while two open jobs share it (a sync from another node can bring a second one in; queue alone never makes one).
    if !job.name.is_empty() {
        if let Some(why) = crate::live::check(snap, &ctx.runs_dir, &job.name, &job.id)? {
            // A live Praxis run of the name also says where it is (its praxis runs line).
            let live = snap.open_named(&job.name).into_iter().find(|o| o.id != job.id && snap.state_of(&o.id) == State::Running);
            bail!("{}{}", Shown::new(&why), live.map(|o| now_line(j, snap, &o.id)).unwrap_or_default());
        }
        let others: Vec<&Job> = snap.open_named(&job.name).into_iter().filter(|o| o.id != job.id).collect();
        if !others.is_empty() {
            bail!("job name {} is held by {} open jobs ({}, {}); retire all but one", job.name, others.len() + 1, job.id, others.iter().map(|o| o.id.as_str()).collect::<Vec<_>>().join(", "));
        }
    }
    // A node that runs one heavy job at a time (phobos): this one waits, its signature unused, until that one ends.
    if let Some(live) = crate::place::heavy_running(snap, &job, &ctx.node_id) {
        bail!("waits: heavy job {} is running on {}, which runs one heavy job at a time", live.id, Shown::line(&ctx.node_id, 80));
    }
    // The verb this start is, and whether it ever starts this job (a hands step is only resumed, a script only run).
    let verb = approval::Verb::of_start(want_hands, &ctx.starter, mode);
    approval::verb_takes(&job, &verb).map_err(|e| anyhow!("{e}"))?;
    let intents = approval::find_intents(&ctx.chitin_jobs_dir, id).map_err(|e| anyhow!("{e}"))?;
    let now = clock::now_secs();
    let intent = approval::first_admitted(&intents, &mut |i: &approval::Intent| start_plan(j, snap, ctx, &job, &verb, &ctx.starter, i, now).admitted).map_err(|e: Refusal| anyhow!("{e}"))?;
    Ok((job, intent))
}

/// One start of `job` on one sign: the verb and start, what the record says of the sign's use (`sign_use`), and the
/// gate's answer (`approval::verb_takes`, then `approval::admit` with this verb's seats and mode). Every real start
/// decides through this (`gate`, for `praxis run`, `run --apply` and its detached run, `resume` and `serve-starts`;
/// `detached_start_ticket`), and `praxis show` reads the same result for the start each sign names (`sign_state`).
/// It reads the sign's use and the job's class seats here and decides in `approval::plan` (where `praxis run --apply`
/// counts no class seats, as its ticket counts none today).
pub fn start_plan(j: &Journal, snap: &Snapshot, ctx: &RunCtx, job: &Job, verb: &approval::Verb, starter: &Starter, intent: &approval::Intent, now: u64) -> approval::Plan {
    approval::plan(job, intent, verb, starter, sign_use(j, snap, job, intent), class_seats(ctx, snap, job, now).as_deref(), now)
}

/// The class covering `job` now, by its policy (`ctx.policy`) and its imported script's recorded path
/// (`ScriptImport.from`). None for a job with no class: no policy file, no class named it, or it has no
/// recorded import path to check a class's `source_dir` against.
fn job_class<'a>(ctx: &'a RunCtx, snap: &Snapshot, job: &Job, now: u64) -> Option<&'a crate::policy::Class> {
    let policy = ctx.policy.as_ref()?;
    let from = snap.imports.iter().find(|si| si.job == job.id).map(|si| si.from.as_str());
    policy.class_for(job, from, now)
}

/// The seats that may sign for `job` in Bobby's place, from its class (`policy::Approver::Seats`). None for a
/// bobby-class job: no class covers it, or its class's approver is `"bobby"` (today's rule, unchanged).
fn class_seats(ctx: &RunCtx, snap: &Snapshot, job: &Job, now: u64) -> Option<Vec<String>> {
    match &job_class(ctx, snap, job, now)?.approver {
        crate::policy::Approver::Seats(seats) => Some(seats.clone()),
        crate::policy::Approver::Bobby => None,
    }
}

/// How this approval is recorded on the run: `class:<name>/<signer>` when a class covers the job (its approver
/// named the seat that signed, or named Bobby himself under that class), else the approval's own id, as before
/// classes existed.
fn recorded_approval(ctx: &RunCtx, snap: &Snapshot, job: &Job, intent: &approval::Intent, now: u64) -> String {
    match job_class(ctx, snap, job, now) {
        // A record key, matched byte for byte by `sign_use`: never escaped (escaping it would let a use go unmatched).
        Some(class) => format!("class:{}/{}", class.name, intent.signer),
        None => intent.id.clone(),
    }
}

/// A job placed on a node runs only there (`anywhere` runs wherever it is; None never leaves its node).
pub fn check_placement(job: &Job, node_id: &str) -> Result<()> {
    match job.manifest.runs_on.as_deref() {
        None | Some("anywhere") => Ok(()),
        Some(n) if n == node_id => Ok(()),
        Some(n) => bail!("job {} is placed on {} and this node is {}; it runs there (praxis sync-node pushes it)", job.id, Shown::line(n, 80), Shown::line(node_id, 80)),
    }
}

/// A refusal is a fact too, so "why did nothing happen" has an answer in the record.
/// Whether `praxis run <id> --apply` would find a sign for `job` now, and which: the same decision that start makes
/// (`start_plan` for `Verb::RunApply` by this start), so this never says "signed" where the apply would refuse.
/// Nothing is used up. The outer Err is the record not being readable; the inner one is the gate's refusal.
pub fn signature(j: &Journal, job: &Job, ctx: &RunCtx) -> Result<std::result::Result<approval::Intent, Refusal>> {
    let snap = Snapshot::from_events(&j.load()?);
    let now = clock::now_secs();
    // An unreadable intents folder is the gate's refusal (UNREADABLE), never "nothing signed".
    let intents = match approval::find_intents(&ctx.chitin_jobs_dir, &job.id) {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    Ok(approval::first_admitted(&intents, &mut |i: &approval::Intent| start_plan(j, &snap, ctx, job, &approval::Verb::RunApply, &ctx.starter, i, now).admitted))
}

/// Where `job`'s sign stands now (`approval::SignState`): read-only, nothing is used up. It reads the sign as the run
/// gate does: with the job's class seats (`class_seats`), and a sign counts as used when this node's ledger has it or
/// when a use recorded on another node has synced here (`sign_used`).
/// Err when chitin's signed intents cannot be read: never shown as "unsigned".
/// A sign the gate would admit names its start only when the job's own state lets a start begin (`job_startable`,
/// the check the run and resume gate makes); a retired, done, running or withdrawn job reads `does-not-hold` with the
/// gate's reason (`Refusal::JobState`), never a line naming what starts it. So does a script this node cannot run
/// (`place::check_here`, which every run asks first).
/// A job that belongs to another machine (`other_node`) reads `elsewhere` where it would read "not started" or "never
/// started": this node refuses the start, and a start there is on this record only after a sync.
pub fn sign_state(j: &Journal, snap: &Snapshot, job: &Job, ctx: &RunCtx) -> Result<approval::SignState> {
    let now = clock::now_secs();
    let intents = approval::find_intents(&ctx.chitin_jobs_dir, &job.id).map_err(|e| anyhow!("{e}"))?;
    let other = other_node(snap, job, &ctx.node_id);
    let state = job_startable(j, snap, &job.id)
        .and_then(|()| if other.is_none() && job.hands.is_none() { crate::place::check_here(snap, job, &ctx.node_id) } else { Ok(()) })
        .map_err(|e| e.to_string());
    let s = approval::sign_state(
        &intents,
        &|i: &approval::Intent| {
            let (verb, starter) = approval::named_start(job, i);
            let mut p = start_plan(j, snap, ctx, job, &verb, &starter, i, now);
            if p.admitted.is_ok() {
                if let Err(why) = &state {
                    p.admitted = Err(Refusal::JobState(why.clone()));
                }
            }
            p
        },
        &|i: &approval::Intent| sign_seen(snap, job, i),
    );
    Ok(match (s, other) {
        (approval::SignState::SignedNotStarted { intent, signed_at, .. } | approval::SignState::Lapsed { intent, signed_at, .. }, Some(n)) => approval::SignState::Elsewhere { intent, signed_at, node: n.to_string() },
        (s, _) => s,
    })
}

/// The other machine `job` belongs to: the node it was signed for (`check_placement` refuses it here), or for an
/// `anywhere` job the node the chooser placed it on (`place::check_here` refuses it here). None when it belongs here,
/// or to no node yet.
fn other_node<'a>(snap: &'a Snapshot, job: &'a Job, here: &str) -> Option<&'a str> {
    let named = match job.manifest.runs_on.as_deref() {
        Some("anywhere") => snap.placement(&job.id).map(|(n, _)| n),
        n => n,
    };
    named.filter(|n| *n != here)
}

/// What the record holds of `intent`'s Activities on `job`, for show's wording (`approval::Seen`); the gate decides
/// from `sign_use`, never from this.
/// - `taken_at`: the use fact that names this sign (its `intent`, or as its record the intent id or ledger key).
/// - `started`: an apply run recorded on this sign (its `approval` is the intent id or ledger key), else, when a use
///   fact names when it was taken, the first apply start of the job at or after that time with no other use of the
///   job between, or for a hands step the resume's own record (the step set done by `resume`) at or after that time.
///   A run on another node syncs here when it ends, without its start: the ended run counts as that start when it
///   carries the use fact's own `approval` (a class record, `class:<class>/<signer>`, for a class-signed run).
///   None when this record holds no start: a journal append that failed after the consume, or a run on another node
///   that has not ended or synced yet.
/// - `dry_runs`: dry runs recorded on this sign. A dry run never uses a sign up.
pub fn sign_seen(snap: &Snapshot, job: &Job, intent: &approval::Intent) -> approval::Seen {
    let key = intent.use_key(&job.id);
    let names = |a: &str| a == intent.id || a == key;
    let on_sign = |r: &&Run| r.job == job.id && r.approval.as_deref().map_or(false, |a| names(a));
    let uses: Vec<&crate::fold::Consumed> = snap.consumed.iter().filter(|u| u.job == job.id).collect();
    let taken = uses.iter().find(|u| u.intent.as_deref() == Some(intent.id.as_str()) || (u.intent.is_none() && names(&u.approval)));
    let run = |id: &str| format!("run {id} started on it");
    let started = snap.runs.iter().filter(on_sign).find(|r| !r.dry).map(|r| (run(&r.id), r.started_at.clone())).or_else(|| {
        let used = taken?;
        let t = used.at.as_str();
        if job.hands.is_some() {
            let (at, _, _) = snap.state_note(&job.id).filter(|_| snap.state_of(&job.id) == State::Done)?;
            return (at >= t).then(|| ("praxis resume took it and the step was set done".to_string(), at.to_string()));
        }
        let starts = snap.starts.iter().filter(|s| s.job == job.id && !s.dry).map(|s| (&s.id, &s.started_at));
        let ends = snap.runs.iter().filter(|r| r.job == job.id && !r.dry && r.approval.as_deref() == Some(used.approval.as_str())).map(|r| (&r.id, &r.started_at));
        let (id, at) = starts.chain(ends).filter(|(_, at)| at.as_str() >= t).min_by(|a, b| a.1.cmp(b.1))?;
        let other = uses.iter().any(|u| u.at.as_str() > t && u.at.as_str() <= at.as_str());
        if other { None } else { Some((run(id), at.clone())) }
    });
    approval::Seen { started, taken_at: taken.map(|u| u.at.clone()), dry_runs: snap.runs.iter().filter(on_sign).filter(|r| r.dry).count() }
}

/// Did a run use `intent` for `job`? Read from uses only, never from runs: this node's single-use ledger, and the
/// `ApprovalConsumed` facts the record holds from every node (a run elsewhere uses the sign in that node's ledger; its
/// fact syncs here). Only a run or resume that used a sign writes that fact, so a dry run never counts.
/// - A fact that names this sign (its `intent`, or as its record the intent id or ledger key): `Used`.
/// - A fact with no `intent` (written before facts named their sign), recorded under a class as this signer's, made
///   inside this sign's window: `Unknown`. It may have used this sign or another of the same signer's, and the record
///   cannot say which, so the gate refuses the sign rather than guess.
/// - The ledger cannot be read for this sign (`Journal::is_consumed` errs): `Unreadable` with the error, which the gate
///   refuses (UNREADABLE) without asking for a new sign; an unreadable ledger is never taken as unused.
/// - Else `Unused`.
pub fn sign_use(j: &Journal, snap: &Snapshot, job: &Job, intent: &approval::Intent) -> approval::Use {
    let key = intent.use_key(&job.id);
    match j.is_consumed(&key) {
        Ok(true) => return approval::Use::Used,
        Ok(false) => {}
        Err(e) => return approval::Use::Unreadable(format!("{e:#}")),
    }
    let by_signer = |a: &str| a.starts_with("class:") && a.rsplit_once('/').map_or(false, |(_, signer)| signer == intent.signer);
    let in_window = |at: &str| clock::parse_iso(at).map_or(true, |t| t + approval::SKEW_SECS >= intent.signed_at && t <= intent.signed_at + approval::TTL_SECS);
    let mut unknown = false;
    for u in snap.consumed.iter().filter(|u| u.job == job.id) {
        match &u.intent {
            Some(i) if *i == intent.id => return approval::Use::Used,
            Some(_) => {}
            None if u.approval == key || u.approval == intent.id => return approval::Use::Used,
            None if by_signer(&u.approval) && in_window(&u.at) => unknown = true,
            None => {}
        }
    }
    if unknown {
        approval::Use::Unknown
    } else {
        approval::Use::Unused
    }
}

fn record_refusal(j: &Journal, job: &Job, ctx: &RunCtx, e: anyhow::Error) -> anyhow::Error {
    match j.append(&Event::RunRecorded { at: clock::now_iso(), run: refused_run(job, &e.to_string(), ctx.run_id.as_deref(), &ctx.starter) }) {
        Ok(()) => e,
        Err(w) => w,
    }
}

/// What a run checks before anything is used up: placement, the script, preflight, dry mode, and a signature
/// (`gate`, whose refusal is recorded). `praxis run` asks this before it starts the detached run, so a refusal
/// is answered at once; the run itself checks again (`run_job`).
pub fn check_start(j: &Journal, id: &str, ctx: &RunCtx) -> Result<()> {
    owner_of(&ctx.caller_env)?;
    check(j, id, ctx).map(|_| ())
}

fn check(j: &Journal, id: &str, ctx: &RunCtx) -> Result<(Job, Vec<u8>, PathBuf)> {
    let snap = Snapshot::from_events(&j.load()?);
    let job = snap.job(id).cloned().ok_or_else(|| anyhow!("no job {}", Shown::line(id, 80)))?;
    check_placement(&job, &ctx.node_id)?;
    // This node's kind may refuse the job's work (phobos: no builds, compiles, tests, nix or large clones).
    crate::place::check_here(&snap, &job, &ctx.node_id)?;
    let script = j.get_blob(job.script_sha256.as_deref().ok_or_else(|| anyhow!("job {} is a hands step: use resume", Shown::line(id, 80)))?)?;
    let work = j.dir().join("run");
    if !work.exists() {
        std::fs::create_dir_all(&work)?;
    }
    // Nothing is consumed or recorded as running unless the run can start.
    // Preflight with placeholders for the secrets: it checks the job, not the values, and must not ask 1Password yet.
    let placeholders: BTreeMap<String, String> = job.manifest.secrets.iter().map(|s| (s.clone(), String::new())).collect();
    let mode = ctx.mode();
    let dry = mode == Mode::Dry;
    run::preflight(&RunRequest { job: &job, script: &script, caller_env: &ctx.caller_env, inputs: &ctx.inputs, work_dir: &work, interpreter: &ctx.interpreter, approval: None, dry, run_id: None, secrets: &placeholders })?;
    // Dry by default: a script that has not declared it honors PRAXIS_MODE=dry is not run dry at all, because
    // nothing then says it would change nothing.
    if dry {
        if let Err(why) = approval::verb_takes(&job, &approval::Verb::RunDry) {
            bail!("{}. Read it (praxis show {}), then apply with: {}", Shown::new(&why), Shown::line(id, 80), apply_line(&snap, &job, &ctx.inputs));
        }
    }
    // A dry run needs a signature that covers it too (the script still runs), but never uses one up, moves the
    // job's state or advances its sitting: the apply that follows is the run.
    match gate(j, &snap, id, ctx, false, mode) {
        Ok((job, _)) => Ok((job, script, work)),
        Err(e) => Err(record_refusal(j, &job, ctx, e)),
    }
}

pub fn run_job(j: &Journal, id: &str, ctx: &RunCtx, on_line: &mut dyn FnMut(&str, &str)) -> Result<RunResult> {
    let mode = ctx.mode();
    let dry = mode == Mode::Dry;
    // Who starts it comes first: a refused name uses nothing up and records nothing.
    let owner = owner_of(&ctx.caller_env)?;
    // 1. signed? (not used up yet) 2. only then fetch the secrets 3. still signed and runnable? 4. use the signature up 5. run.
    let (job, script, work) = check(j, id, ctx)?;
    let refuse = |e: anyhow::Error| -> Result<RunResult> { Err(record_refusal(j, &job, ctx, e)) };
    // A dry run gets no secret: it shows what an apply would do and must not act, so it gets the same empty
    // placeholders preflight checks with, and never makes 1Password prompt.
    let resolved: BTreeMap<String, String> = if dry {
        job.manifest.secrets.iter().map(|s| (s.clone(), String::new())).collect()
    } else {
        match secrets::resolve(&job, ctx.secret_source.as_ref()) {
            Ok(s) => s,
            Err(e) => return refuse(e),
        }
    };
    // From the last gate until the run is registered, one start at a time on this record: the live check per name,
    // the one-heavy-job limit and the job's state are read and written under one lock, so two starts cannot both
    // pass (`start_lock`).
    let hold = start_lock(j)?;
    // Fetching secrets can wait on a 1Password prompt for as long as it is left open. What step 1 saw may no
    // longer hold: the job may have been retired, started elsewhere, or the signature may have expired. Look again
    // at the journal as it is now, and use the approval that passes now.
    let snap = Snapshot::from_events(&j.load()?);
    // A sync may have given an `anywhere` job to another node meanwhile; the gate does not read the placement.
    if let Err(e) = crate::place::check_here(&snap, &job, &ctx.node_id) {
        return refuse(e);
    }
    let (job, intent) = match gate(j, &snap, id, ctx, false, mode) {
        Ok(x) => x,
        Err(e) => return refuse(e),
    };
    let recorded = recorded_approval(ctx, &snap, &job, &intent, clock::now_secs());
    if !dry {
        if !j.consume(&intent.use_key(id))? {
            return refuse(anyhow!("{}", Refusal::Replay));
        }
        j.append(&Event::ApprovalConsumed { at: clock::now_iso(), approval: recorded.clone(), job: id.into(), intent: Some(intent.id.clone()) })?;
    }
    // Registered as it starts, before the job is set Running: what, who, where, and the process and log to look at.
    // A crash after this leaves an open start that `mark_stale` ends (and frees the job); a crash before the job is
    // Running leaves nothing held. Its end is the Run below.
    let rid = ctx.run_id.clone().unwrap_or_else(|| new_id(&format!("run|{id}")));
    let log = run_log_path(j, &rid);
    // The start records its log only when the log is there; a log path that cannot be checked refuses the start rather
    // than record a run with no log.
    let log = if log.try_exists().map_err(|e| anyhow!("run {rid}'s log {} could not be checked: {e}", log.display()))? { log.to_string_lossy().to_string() } else { String::new() };
    let start = RunStart { id: rid.clone(), job: job.id.clone(), name: job.name.clone(), command: start_command(&snap, &job, !dry, &ctx.inputs), owner, dry, node: ctx.node_id.clone(), boundary: job.manifest.boundary, pid: std::process::id(), log, started_at: clock::now_iso() };
    j.append(&Event::RunStarted { at: clock::now_iso(), start: start.clone() })?;
    if !dry {
        set(j, id, State::Running, "praxis", "run started")?;
    }
    drop(hold);
    let limits = crate::place::limits_here(&snap, &ctx.node_id);
    let req = RunRequest { job: &job, script: &script, caller_env: &ctx.caller_env, inputs: &ctx.inputs, work_dir: &work, interpreter: &ctx.interpreter, approval: Some(recorded.clone()), dry, run_id: Some(rid), secrets: &resolved };
    // A seat stands until stopped, starting again after each exit; its dry run is one start, like any job's.
    let outcome = if job.kind == crate::model::SEAT_KIND && !dry { run::execute_seat(&req, &limits, run::SEAT_BACKOFF, on_line) } else { run::execute_with(&req, &limits, on_line) };
    let outcome = match outcome {
        Ok(mut o) => {
            o.run.started_by = Some(ctx.starter.clone());
            o
        }
        Err(e) => {
            if !dry {
                set(j, id, State::Failed, "praxis", &format!("could not run: {}", Shown::new(&e.to_string())))?;
            }
            // Its start is ended too, so the record shows no live run of it.
            end_open_run(j, &start, format!("could not run: {}", Shown::new(&e.to_string())), "could not run")?;
            return Err(e);
        }
    };
    j.put_blob(&outcome.log)?;
    j.append(&Event::RunRecorded { at: clock::now_iso(), run: outcome.run.clone() })?;
    let mut rep = outcome.report.clone();
    rep.node = ctx.node_id.clone();
    rep.placement_reason = crate::place::reason(&snap, &job, &ctx.node_id);
    j.append(&Event::ReportRecorded { at: clock::now_iso(), report: rep })?;
    if dry {
        let line = apply_line(&Snapshot::from_events(&j.load()?), &job, &ctx.inputs);
        return Ok(RunResult { run: outcome.run, report: Err("a dry run is not reported to the asker".into()), apply_line: Some(line), script: vec![] });
    }
    // Item 18: a fleet-decisions script whose job just had its first real successful run is retired into
    // retired/ beside it, before the job is marked done. A failure here is said, and never fails the run.
    let script = if outcome.run.succeeded() {
        crate::import::retire_scripts(j, Some(&job.id), true).map(|v| v.iter().map(|f| f.line(true)).collect::<Vec<String>>()).unwrap_or_else(|e| vec![format!("could not retire the imported script: {}", Shown::new(&format!("{e:#}")))])
    } else {
        vec![]
    };
    set(j, id, if outcome.run.succeeded() { State::Done } else { State::Failed }, "praxis", &outcome.run.summary)?;
    advance_sitting(j, &job)?;
    let report = if ctx.report { chitin::report(&ctx.home, &job, &outcome.run).map_err(|e| e.to_string()) } else { Err("not reported (--no-report)".into()) };
    Ok(RunResult { run: outcome.run, report, apply_line: None, script })
}

/// What one look by `praxis serve-starts` did.
#[derive(Debug, Default)]
pub struct Look {
    pub at: String,
    /// Jobs it started, each with its run (and whether the asker was told) or why it could not start.
    pub started: Vec<(String, Result<RunResult, String>)>,
    /// Jobs signed to start on this node that it left, and why (no signature yet, an earlier step, ...).
    pub left: Vec<(String, String)>,
}

impl Look {
    /// The log of this look: one line for the look, one per job. Every wait says why and when it looks again.
    pub fn lines(&self, node: &str, next: &str) -> Vec<String> {
        let mut v = vec![format!("serve-starts on {}: looked at {}; started {}, left {}; next look {next}", Shown::line(node, 80), self.at, self.started.len(), self.left.len())];
        for (id, r) in &self.started {
            let id = Shown::line(id, 80);
            v.push(match r {
                Ok(r) => format!("  started {id}: run {} {}; {}", Shown::line(&r.run.id, 80), Shown::new(&r.run.summary), match &r.report {
                    Ok(_) => "reported to the asker over chitin".to_string(),
                    Err(e) => format!("not reported to the asker: {}", Shown::new(&e.to_string())),
                }),
                Err(e) => format!("  could not start {id}: {}", Shown::new(&e.to_string())),
            });
        }
        for (id, why) in &self.left {
            v.push(format!("  left {}: {}; looks again {next}", Shown::line(id, 80), Shown::new(why)));
        }
        v
    }
}

/// One look: starts, on this node, each job Bobby signed to be started here once his signature arrives
/// (`start_on_sign`). A job is started only when the full run gate passes for this start, so the approval must
/// name this node's serve pass; a job signed for a hands-on start is never started here. One pass, no loop and
/// no timer: run it when chitin's jobs dir changes (a launchd WatchPaths or systemd path unit on it).
pub fn serve_starts(j: &Journal, ctx: &RunCtx, on_line: &mut dyn FnMut(&str, &str)) -> Result<Look> {
    if ctx.starter.serve.as_deref() != Some(ctx.node_id.as_str()) {
        bail!("serve-starts runs as node {}'s serve pass; this start is {}", Shown::line(&ctx.node_id, 80), Shown::new(&ctx.starter.describe()));
    }
    let mut look = Look { at: clock::now_iso(), ..Default::default() };
    let snap = Snapshot::from_events(&j.load()?);
    // The jobs this node's serve pass starts: the same rule `start_plan` puts to every sign (`approval::verb_takes`).
    let serve = approval::Verb::Serve(ctx.node_id.clone());
    let mut mine: Vec<Job> = snap.jobs.iter().filter(|x| approval::verb_takes(x, &serve).is_ok() && matches!(snap.state_of(&x.id), State::Waiting | State::Failed)).cloned().collect();
    mine.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    for job in mine {
        // Looked at again for each job: an earlier start in this look may have changed what is runnable.
        let snap = Snapshot::from_events(&j.load()?);
        match gate(j, &snap, &job.id, ctx, false, ctx.mode()) {
            // Not started, so nothing is recorded as refused: an unsigned job waiting here is the normal case.
            Err(e) => look.left.push((job.id.clone(), e.to_string())),
            Ok(_) => look.started.push((job.id.clone(), run_job(j, &job.id, ctx, on_line).map_err(|e| e.to_string()))),
        }
    }
    Ok(look)
}

/// Bobby has done the thing a hands step asked for. Needs his signature on the step, like a run does.
pub fn resume(j: &Journal, id: &str, ctx: &RunCtx) -> Result<()> {
    let snap = Snapshot::from_events(&j.load()?);
    // Picked, not used up, until every check has passed: a refused resume must leave the signature usable.
    let (job, intent) = gate(j, &snap, id, ctx, true, Mode::Apply)?;
    if snap.state_of(id) != State::AwaitingHands {
        bail!("step {} is not waiting for hands yet (it is {})", Shown::line(id, 80), snap.state_of(id).as_str());
    }
    if !j.consume(&intent.use_key(id))? {
        bail!("{}", Refusal::Replay);
    }
    let recorded = recorded_approval(ctx, &snap, &job, &intent, clock::now_secs());
    j.append(&Event::ApprovalConsumed { at: clock::now_iso(), approval: recorded, job: id.into(), intent: Some(intent.id.clone()) })?;
    set(j, id, State::Done, "bobby", "hands done")?;
    advance_sitting(j, &job)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// bash 3.2's `$'…'` decoding (macOS's /bin/bash; its ANSI-C quoting has no `\u`), for the escapes it defines:
    /// `\xHH` (1 or 2 hex digits), octal `\NNN` (1 to 3 digits), `\\`, `\'`, `\"`, `\n`, `\t`, `\r`, `\e`, `\a`, `\b`,
    /// `\f`, `\v`. Any other byte is itself. `word` is one whole `$'…'` word; anything after its closing quote is an error.
    fn bash32_ansi_c(word: &str) -> Vec<u8> {
        let b = word.as_bytes();
        assert!(b.starts_with(b"$'"), "not a $'…' word: {word:?}");
        let (mut i, mut out) = (2, Vec::new());
        loop {
            let c = *b.get(i).unwrap_or_else(|| panic!("unclosed $'…': {word:?}"));
            i += 1;
            match c {
                b'\'' => {
                    assert_eq!(i, b.len(), "bytes after the closing quote: {word:?}");
                    return out;
                }
                b'\\' => {
                    let e = b[i];
                    i += 1;
                    let hex = |x: u8| (x as char).to_digit(16);
                    match e {
                        b'x' => {
                            let mut v = 0u32;
                            let mut n = 0;
                            while n < 2 && i < b.len() && hex(b[i]).is_some() {
                                v = v * 16 + hex(b[i]).unwrap();
                                i += 1;
                                n += 1;
                            }
                            assert!(n > 0, "\\x with no digit: {word:?}");
                            out.push(v as u8);
                        }
                        b'0'..=b'7' => {
                            let mut v = (e - b'0') as u32;
                            let mut n = 1;
                            while n < 3 && i < b.len() && (b'0'..=b'7').contains(&b[i]) {
                                v = v * 8 + (b[i] - b'0') as u32;
                                i += 1;
                                n += 1;
                            }
                            out.push(v as u8);
                        }
                        b'\\' => out.push(b'\\'),
                        b'\'' => out.push(b'\''),
                        b'"' => out.push(b'"'),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'e' => out.push(0x1B),
                        b'a' => out.push(0x07),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'v' => out.push(0x0B),
                        other => {
                            out.push(b'\\');
                            out.push(other);
                        }
                    }
                }
                other => out.push(other),
            }
        }
    }

    /// Codex on 66c9557 (ops.rs:305–320; model.rs:89–94): the apply hint rewrote U+FE0F as a literal `\u{FE0F}`, so the
    /// pasted apply got a different input from the dry run. Now an input with a hidden character, a quote, a backslash
    /// or a newline is printed as `$'…'` that bash 3.2 decodes to the same bytes, and the hint itself is pure printable
    /// ASCII.
    #[test]
    fn the_apply_hint_quotes_an_input_so_bash_reads_back_the_same_bytes() {
        let words = [
            "note=a\u{202E}b\ncd 'q' \"dq\" \\ back \u{FE0F} \u{1F989} ünïcode $HOME `id` \t end",
            "note=it's",
            "note=\u{FE0F}",
            "note=\\x41 \\101 \\n",
            "note=\u{2028}\u{E0041}\u{AD}0f",
        ];
        for w in words {
            let hint = paste_word(w);
            assert!(hint.starts_with("$'") && hint.ends_with('\''), "{hint}");
            assert!(hint.bytes().all(|b| (0x20..0x7F).contains(&b)), "only printable ASCII in the hint: {hint:?}");
            assert!(!hint.chars().any(chitin::hidden), "{hint:?}");
            assert_eq!(bash32_ansi_c(&hint), w.as_bytes(), "{hint}");
            assert_eq!(Shown::new(&hint).as_str(), hint, "the hint reads the same through Shown");
        }
        assert_eq!(paste_word("note=\u{FE0F}"), "$'note=\\xEF\\xB8\\x8F'");
        assert_eq!(paste_word("note=a'b\\c\nd"), "$'note=a\\'b\\\\c\\nd'");
        // Words with none of those stay as before: bare, or in single quotes.
        assert_eq!(paste_word("n=plain"), "n=plain");
        assert_eq!(paste_word("n=two words 🦉"), "'n=two words 🦉'");
        assert_eq!(paste_word("n=$HOME"), "'n=$HOME'");
    }

    /// Codex on 66c9557 (ops.rs:699–706): a 64 KiB tail that did not start at offset 0 could begin inside a line, so
    /// inside an escape the log writer wrote. It drops the leading partial line; a file read from 0 keeps its first
    /// line; a missing file is None and an unreadable one is still an Err.
    #[test]
    fn a_log_tail_drops_its_leading_partial_line() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("log");
        let ps = p.to_str().unwrap();
        // The tail starts at len - 64 KiB, which falls inside the `\u{202E}` of the first line.
        let first = format!("{}\\u{{202E}}first\n", "x".repeat(10));
        let filler = "y".repeat(TAIL_BYTES as usize - 20);
        fs::write(&p, format!("{first}{filler}\nlast line\n")).unwrap();
        let len = fs::metadata(&p).unwrap().len();
        let at = (len - TAIL_BYTES) as usize;
        assert!(at > 10 && at < first.len(), "the tail starts inside the first line: {at}");
        let t = tail_of(ps).unwrap().unwrap();
        assert!(t.starts_with('y') && !t.contains("first") && !t.contains("202E"), "{:?}", &t[..40usize.min(t.len())]);
        assert_eq!(log_last_line(ps), "last line");
        // Read from 0: the first line is whole and kept.
        fs::write(&p, "a\\u{202E}b\nc\n").unwrap();
        assert_eq!(tail_of(ps).unwrap().unwrap(), "a\\u{202E}b\nc\n");
        // One line longer than the tail: said, never a piece of it and never "no output yet".
        fs::write(&p, "z".repeat(TAIL_BYTES as usize + 5)).unwrap();
        assert_eq!(log_last_line(ps), "(its last line is longer than 64 KiB; not shown)");
        assert_eq!(tail_of(d.path().join("missing").to_str().unwrap()), Ok(None));
        assert_eq!(tail_of(""), Ok(None));
        // A directory opens but cannot be read as a log: an Err, as since #63.
        assert!(tail_of(d.path().to_str().unwrap()).is_err());
    }

    /// CI-side check against a real bash, only where /bin/bash exists at test time (it needs no new tool): bash prints
    /// each hint's word back byte for byte. Where there is no /bin/bash the test says so and checks nothing.
    #[test]
    fn the_apply_hint_reads_back_byte_exact_through_bin_bash_when_present() {
        let bash = std::path::Path::new("/bin/bash");
        if !bash.is_file() {
            eprintln!("skipped: no /bin/bash here; the pure-Rust decoder test covers bash 3.2's rules");
            return;
        }
        for w in ["note=a\u{202E}b\ncd 'q' \"dq\" \\ back \u{FE0F} \u{1F989} ünïcode $HOME `id` end", "note=it's", "note=\u{2028}\u{AD}0f"] {
            let hint = paste_word(w);
            let out = std::process::Command::new(bash).arg("-c").arg(format!("printf %s {hint}")).env_clear().output().unwrap();
            assert!(out.status.success(), "{hint}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(out.stdout, w.as_bytes(), "{hint}");
        }
    }

    struct World {
        _t: tempfile::TempDir,
        j: Journal,
        ctx: RunCtx,
        chitin: PathBuf,
        bin: String,
    }

    fn world() -> World {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let gh = bin.join("gh");
        fs::write(&gh, "#!/bin/sh\necho \"gh $*\"\n").unwrap();
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
        let chitin = t.path().join("chitin-jobs");
        fs::create_dir_all(&chitin).unwrap();
        let ctx = RunCtx { home: t.path().to_str().unwrap().into(), caller_env: [("HOME", t.path().to_str().unwrap()), ("USER", "u")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(), inputs: BTreeMap::new(), chitin_jobs_dir: chitin.clone(), interpreter: "/bin/sh".into(), report: false, node_id: "test-node".into(), starter: Starter { uid: approval::own_uid(), terminal: Some("/dev/ttys009".into()), serve: None }, secret_source: Box::new(crate::secrets::tests::Fake([("op-item".to_string(), "s3cret-value".to_string())].into())), apply: true, run_id: None, runs_dir: t.path().join("runs"), policy: None };
        let j = Journal::open(t.path().join("praxis")).unwrap();
        World { bin: bin.to_string_lossy().into(), _t: t, j, ctx, chitin }
    }

    /// A sign's use is read from use facts only (Codex on 1b7c899, ops.rs:879-890). A fact that names its sign is that
    /// sign's use, from any node and any verb (a resume too: finding 4); a dry run writes none, so it never counts
    /// (finding 5); two signs of one signer under a class are told apart by the sign the fact names (finding 6); and an
    /// old class fact, which names none, leaves that signer's signs in its window unknown, never unused.
    #[test]
    fn a_signs_use_is_read_from_use_facts_only() {
        use approval::Use;
        let job = crate::fold::tests::job("0123456789ab", "t", None, false);
        let intent = |id: &str, signer: &str, at: u64| approval::Intent { id: id.into(), text: approval::intent_text(&job), signed_at: at, signer: signer.into(), verifier: "external-signer".into(), closed: false };
        let fact = |w: &World, approval: &str, named: Option<&str>| w.j.append(&Event::ApprovalConsumed { at: clock::iso(1100), approval: approval.into(), job: job.id.clone(), intent: named.map(String::from) }).unwrap();
        let use_of = |w: &World, i: &approval::Intent| sign_use(&w.j, &Snapshot::from_events(&w.j.load().unwrap()), &job, i);
        let w = world();
        assert_eq!(use_of(&w, &intent("i1", "bobby", 1000)), Use::Unused);
        // A run on the record under the class, with no use fact (a dry run's record): no sign was used.
        let ran = Run { id: "a1a1a1a1a1a1".into(), job: job.id.clone(), name: String::new(), started_at: clock::iso(1100), ended_at: clock::iso(1101), exit: Some(0), signal: None, spawn_error: None, boundary_used: Boundary::None, env_digest: String::new(), output_digest: String::new(), output_bytes: 0, approval: Some("class:fleet/work-desktop".into()), summary: String::new(), dry: true, started_by: None };
        w.j.append(&Event::RunRecorded { at: clock::iso(1101), run: ran }).unwrap();
        assert_eq!(use_of(&w, &intent("i1", "work-desktop", 1000)), Use::Unused, "a dry run uses no sign");
        // A use made on another node, synced here: the old form names the intent as its record.
        fact(&w, "i1", None);
        assert_eq!(use_of(&w, &intent("i1", "bobby", 1000)), Use::Used);
        assert_eq!(use_of(&w, &intent("i2", "bobby", 1000)), Use::Unused, "another intent stays unused");
        // A class use that names its sign (a run's or a resume's, from any node).
        let w = world();
        fact(&w, "class:fleet/work-desktop", Some("i1"));
        assert_eq!(use_of(&w, &intent("i1", "work-desktop", 1000)), Use::Used);
        assert_eq!(use_of(&w, &intent("i2", "work-desktop", 1000)), Use::Unused, "the same seat's other sign in the same window was not used");
        // An old class use naming no sign: that seat's signs in its window are unknown; another seat's are not.
        let w = world();
        fact(&w, "class:fleet/work-desktop", None);
        assert_eq!(use_of(&w, &intent("i1", "work-desktop", 1000)), Use::Unknown);
        assert_eq!(use_of(&w, &intent("i2", "work-desktop", 1000)), Use::Unknown);
        assert_eq!(use_of(&w, &intent("i1", "other-seat", 1000)), Use::Unused);
        assert_eq!(use_of(&w, &intent("i3", "work-desktop", 1100 + approval::SKEW_SECS + 60)), Use::Unused, "a use before this sign was signed is not its use");
    }

    /// Show and the real entry points decide through one plan (`start_plan`). Codex on 1b7c899, class 7: the old test fed
    /// show's own named start to both sides. Here each case runs the real verb, and reads show's sign state for the
    /// same sign (`sign_state`, which `praxis show` prints; its binary is run in tests/run_cli.rs).
    #[test]
    fn show_says_signed_not_started_only_for_a_start_a_real_entry_point_takes() {
        let state = |w: &World, job: &Job| sign_state(&w.j, &Snapshot::from_events(&w.j.load().unwrap()), job, &w.ctx).unwrap();

        // An apply signed for this account at a terminal: show and the review name `praxis run --apply`; that start's
        // check passes and its ticket is issued; the run uses the sign, and show then says used.
        let w = world();
        let job = queue(&w.j, spec(&w, "apply", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let s = state(&w, &job);
        let apply_cmd = format!("`praxis run {} --apply`", job.id);
        assert_eq!(s.as_str(), "signed-not-started", "{}", s.line(&job.id));
        assert!(s.line(&job.id).contains(&apply_cmd) && review(&job).as_str().contains(&apply_cmd), "{}\n{}", s.line(&job.id), review(&job));
        check_start(&w.j, &job.id, &w.ctx).unwrap();
        detached_start_ticket(&w.j, &job, &BTreeMap::new(), "a1b2c3d4e5f6", &w.ctx).unwrap();
        run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap();
        assert_eq!(state(&w, &job).as_str(), "used");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.consumed.last().and_then(|u| u.intent.as_deref()), Some("aabbccddeeff"), "the use fact names its sign");

        // A dry sign on a job with no dry mode: `praxis run` refuses it, so show never names it (finding 2, approval.rs:640).
        let mut w = world();
        let job = queue(&w.j, spec(&w, "no dry mode", "echo hi")).unwrap();
        sign_for(&w, &job, "aabbccddeef1", Mode::Dry);
        let s = state(&w, &job);
        assert_eq!(s.as_str(), "does-not-hold", "{}", s.line(&job.id));
        assert!(s.line(&job.id).contains("declares no dry mode") && !s.line(&job.id).contains("praxis run"), "{}", s.line(&job.id));
        w.ctx.apply = false;
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string().contains("declares no dry mode"));
        assert!(!w.j.used("aabbccddeef1"));

        // A hands step: show and the review name `praxis resume`, never `praxis run` (finding 8, ops.rs:244); resume
        // takes the sign, and its use fact names it, so show then says used (finding 4).
        let w = world();
        let mut q = spec(&w, "press the key", "");
        q.script = None;
        q.hands = Some("Press the key".into());
        let step = queue(&w.j, q).unwrap();
        sign(&w, &step, "d00000000001");
        let s = state(&w, &step);
        let resume_cmd = format!("`praxis resume {}`", step.id);
        assert_eq!(s.as_str(), "signed-not-started", "{}", s.line(&step.id));
        assert!(s.line(&step.id).contains(&resume_cmd) && !s.line(&step.id).contains("praxis run"), "{}", s.line(&step.id));
        assert!(review(&step).as_str().contains(&resume_cmd), "{}", review(&step));
        resume(&w.j, &step.id, &w.ctx).unwrap();
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.consumed.last().and_then(|u| u.intent.as_deref()), Some("d00000000001"));
        assert_eq!(state(&w, &step).as_str(), "used");

        // A serve line naming a node the job is not queued to start on: that node's serve pass never looks at it, so show
        // says no such start (finding 1, approval.rs:638). The pass on its own node takes a sign for it.
        let mut w = world();
        let mut q = spec(&w, "from the phone", "echo phone");
        q.start_on_sign = Some("test-node".into());
        let phone = queue(&w.j, q).unwrap();
        let text = approval::intent_text(&phone).replace("serve-starts on test-node", "serve-starts on other-node");
        assert!(text.contains("serve-starts on other-node"), "{text}");
        let v = serde_json::json!({"id": "112233445566", "as": "bobby", "to": phone.asker, "text": text, "signed": {"at": clock::iso(clock::now_secs()), "verifier": "external-signer"}, "delivery": {"outcome": "written"}, "closed": null});
        fs::write(w.chitin.join("112233445566.json"), v.to_string()).unwrap();
        let s = state(&w, &phone);
        assert_eq!(s.as_str(), "does-not-hold", "{}", s.line(&phone.id));
        assert!(s.line(&phone.id).contains("never starts job"), "{}", s.line(&phone.id));
        w.ctx.node_id = "other-node".into();
        w.ctx.starter = Starter { uid: approval::own_uid(), terminal: None, serve: Some("other-node".into()) };
        let look = serve_starts(&w.j, &w.ctx, &mut |_, _| {}).unwrap();
        assert!(look.started.is_empty() && look.left.is_empty(), "the pass on other-node never looks at it: {:?}", look.left);
        assert!(!w.j.used("112233445566"));
        w.ctx.node_id = "test-node".into();
        w.ctx.starter = Starter { uid: approval::own_uid(), terminal: None, serve: Some("test-node".into()) };
        // On its own node the pass refuses the same sign too (it names another node's pass), using nothing up.
        let look = serve_starts(&w.j, &w.ctx, &mut |_, _| {}).unwrap();
        assert!(look.started.is_empty() && look.left.len() == 1 && look.left[0].1.starts_with("START"), "{:?}", look.left);
        sign(&w, &phone, "112233445567");
        let s = state(&w, &phone);
        assert_eq!(s.as_str(), "signed-not-started", "{}", s.line(&phone.id));
        assert!(s.line(&phone.id).contains("serve-starts pass on test-node"), "{}", s.line(&phone.id));
        let look = serve_starts(&w.j, &w.ctx, &mut |_, _| {}).unwrap();
        assert_eq!(look.started.len(), 1, "{:?}", look.left);
        assert!(w.j.used("112233445567") && !w.j.used("112233445566"));
    }

    /// Tests queue against a spec they write (crate::name::tests), never the shared file.
    fn queue(j: &Journal, s: QueueSpec) -> Result<Job> {
        super::queue(j, s, &crate::name::tests::spec())
    }

    fn spec(w: &World, title: &str, script: &str) -> QueueSpec {
        QueueSpec { name: crate::name::tests::fresh(), title: title.into(), why: "because".into(), asker: "seat-a".into(), kind: "legacy-script".into(), boundary: Some(Boundary::Session), reason: Some("test".into()), path: vec![w.bin.clone()], effect: "prints".into(), undo: Some("nothing to undo".into()), script: Some(script.as_bytes().to_vec()), timeout_secs: Some(10), ..Default::default() }
    }

    /// What chitin keeps after Bobby signs the queued intent.
    fn sign(w: &World, job: &Job, id: &str) {
        let v = serde_json::json!({"id": id, "as":"bobby", "to": job.asker, "text": approval::intent_text(job), "signed": {"at": clock::iso(clock::now_secs()), "verifier": "external-signer"}, "delivery": {"outcome":"written"}, "closed": null});
        fs::write(w.chitin.join(format!("{id}.json")), v.to_string()).unwrap();
    }

    /// As `sign`, but as a named seat with its own seat key, the way a class's seats approver counts.
    fn sign_as(w: &World, job: &Job, id: &str, seat: &str) {
        let v = serde_json::json!({"id": id, "as": seat, "to": job.asker, "text": approval::intent_text(job), "signed": {"at": clock::iso(clock::now_secs()), "verifier": approval::SEAT_VERIFIER}, "delivery": {"outcome":"written"}, "closed": null});
        fs::write(w.chitin.join(format!("{id}.json")), v.to_string()).unwrap();
    }

    #[test]
    fn queue_then_sign_then_run_records_the_whole_story() {
        let w = world();
        let job = queue(&w.j, spec(&w, "claim it (really)", "gh issue claim 7")).unwrap();
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).q_waiting(crate::fold::Page::first()).len(), 1);
        // unsigned: refused, and the refusal is a recorded fact
        let err = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(err.starts_with("NOT-APPROVED"), "{err}");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert!(snap.q_job_runs(&job.id, crate::fold::Page::first())[0].summary.starts_with("refused: NOT-APPROVED"));
        assert_eq!(snap.state_of(&job.id), State::Waiting, "a refusal does not move the job");

        sign(&w, &job, "aabbccddeeff");
        let mut lines = vec![];
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |s, l| lines.push(format!("{s}:{l}"))).unwrap();
        assert!(r.run.succeeded(), "{}", r.run.summary);
        assert_eq!(lines, vec!["out:gh issue claim 7"]);
        assert_eq!(r.run.approval.as_deref(), Some("aabbccddeeff"));
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.state_of(&job.id), State::Done);
        assert!(snap.q_waiting(crate::fold::Page::first()).is_empty());
        assert!(w.j.get_blob(&r.run.output_digest).unwrap().len() > 0, "the log is a blob addressed by the run's output_digest");

        // the same signature cannot run it again
        let again = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(again.contains("already done"), "{again}");
    }

    #[test]
    fn replay_and_tamper_are_refused_with_codes() {
        let w = world();
        let job = queue(&w.j, spec(&w, "a", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        // a failed job may be retried only with a fresh signature
        let job2 = queue(&w.j, spec(&w, "b", "exit 1")).unwrap();
        sign(&w, &job2, "112233445566");
        assert!(!run_job(&w.j, &job2.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        let e = run_job(&w.j, &job2.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.starts_with("REPLAY"), "{e}");
        // sign a different job's digest onto this id: BIND
        let job3 = queue(&w.j, spec(&w, "c", "echo c")).unwrap();
        let other = queue(&w.j, spec(&w, "d", "echo d")).unwrap();
        let mut forged = other.clone();
        forged.id = job3.id.clone();
        sign(&w, &forged, "99aabbccddee");
        let e = run_job(&w.j, &job3.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.starts_with("BIND-DIGEST"), "{e}");
    }

    #[test]
    fn a_script_edited_on_disk_after_review_does_not_run() {
        let w = world();
        let job = queue(&w.j, spec(&w, "a", "echo reviewed")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        fs::write(w.j.dir().join("blobs").join(job.script_sha256.as_ref().unwrap()), "echo swapped").unwrap();
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("changed on disk"), "{e}");
    }

    #[test]
    fn a_preflight_failure_does_not_burn_the_signature() {
        let w = world();
        let mut s = spec(&w, "a", "echo hi");
        s.inputs = vec![InputSpec { name: "WHO".into(), kind: crate::model::InputKind::Word }];
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddeeff");
        // the run needs an input nobody gave: refused before anything is used up
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string().contains("input WHO is required"));
        assert!(!w.j.used("aabbccddeeff"));
    }

    #[test]
    fn retired_jobs_vanish_from_lists_and_explain_themselves() {
        let w = world();
        let job = queue(&w.j, spec(&w, "old", "echo")).unwrap();
        retire(&w.j, &job.id, "claude-break-glass", "superseded by praxis").unwrap();
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert!(snap.q_waiting(crate::fold::Page::first()).is_empty());
        let d = describe(&snap, &job.id);
        assert!(d.contains("retired") && d.contains("superseded by praxis") && d.contains("claude-break-glass"), "{d}");
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string().contains("retired"));
        assert_eq!(describe(&snap, "ffffffffffff"), "no job or sitting ffffffffffff");
        assert!(retire(&w.j, &job.id, "x", "again").is_err());
    }

    /// Outside text reaches the human only through `Shown`: a hostile title, retire reason and id come out escaped, from
    /// describe and from the gate's error alike, with no raw hidden character left in either.
    #[test]
    fn a_hostile_title_is_escaped_in_describe_and_the_gate_error() {
        let hostile = "evil\u{202E}x\u{2067}y\u{00AD}z\u{2028}a\u{2029}b\nc";
        let raw = ['\u{202E}', '\u{2067}', '\u{00AD}', '\u{2028}', '\u{2029}', '\n'];
        let w = world();
        let job = queue(&w.j, spec(&w, hostile, "echo")).unwrap();
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        let live = describe(&snap, &job.id);
        assert!(live.contains("\\u{202E}") && live.contains("\\u{000A}"), "{live}");
        assert!(!live.contains(&raw[..]), "{live:?}");

        // A seat name holds no hidden character, so `retire` refuses this one; a record that has it is still escaped.
        let by = retire(&w.j, &job.id, "by\u{202E}", hostile).unwrap_err().to_string();
        assert!(by.contains("\\u{202E}") && !by.contains(&raw[..]), "{by:?}");
        w.j.append(&Event::StateSet { at: clock::now_iso(), target: job.id.clone(), state: State::Retired, by: "by\u{202E}".into(), reason: hostile.into() }).unwrap();
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        let d = describe(&snap, &job.id);
        assert!(d.contains("\\u{202E}") && d.contains("\\u{000A}"), "{d}");
        assert!(!d.contains(&raw[..]), "{d:?}");
        let gate = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(gate.contains("\\u{202E}") && gate.contains("\\u{000A}"), "{gate}");
        assert!(!gate.contains(&raw[..]), "{gate:?}");

        let unknown = describe(&snap, hostile);
        assert!(unknown.contains("\\u{202E}") && !unknown.contains(&raw[..]), "{unknown:?}");
        let no_job = run_job(&w.j, hostile, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(no_job.contains("\\u{202E}") && !no_job.contains(&raw[..]), "{no_job:?}");
    }

    #[test]
    fn a_job_needs_a_name_from_the_shared_spec() {
        let w = world();
        let mut s = spec(&w, "a", "echo");
        s.name = String::new();
        assert!(queue(&w.j, s.clone()).unwrap_err().to_string().contains("declares a name"));
        s.name = "Land/Home".into();
        assert!(queue(&w.j, s.clone()).unwrap_err().to_string().contains("does not match fleet:job-name/1"));
        s.name = "land/home".into();
        assert_eq!(queue(&w.j, s).unwrap().name, "land/home");
    }

    #[test]
    fn names_are_unique_and_runs_carry_them_across_versions() {
        let w = world();
        let named = |title: &str, script: &str| {
            let mut s = spec(&w, title, script);
            s.name = "land/home".into();
            s
        };
        let v1 = queue(&w.j, named("v1", "echo one")).unwrap();
        // no dupes: a second open job under the name is refused, naming the holder
        let e = queue(&w.j, named("v2", "echo two")).unwrap_err().to_string();
        assert!(e.contains("held by open job") && e.contains(&v1.id), "{e}");
        sign(&w, &v1, "aabbccddeeff");
        let r1 = run_job(&w.j, &v1.id, &w.ctx, &mut |_, _| {}).unwrap().run;
        assert_eq!(r1.name, "land/home", "the run record holds the name");
        // done, the name is free for the next version; each run keeps its own id
        let v2 = queue(&w.j, named("v2", "echo two")).unwrap();
        sign(&w, &v2, "112233445566");
        let r2 = run_job(&w.j, &v2.id, &w.ctx, &mut |_, _| {}).unwrap().run;
        assert_ne!(r1.id, r2.id);
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.latest_run_named("land/home").map(|r| r.id.as_str()), Some(r2.id.as_str()));
        assert_eq!(snap.job_named("land/home").map(|j| j.id.as_str()), Some(v2.id.as_str()), "no open job: the latest version");
        // retiring an open version frees the name too, and the open one wins the lookup
        let v3 = queue(&w.j, named("v3", "echo three")).unwrap();
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).job_named("land/home").map(|j| j.id.as_str()), Some(v3.id.as_str()));
        retire(&w.j, &v3.id, "seat-a", "wrong script").unwrap();
        assert!(queue(&w.j, named("v4", "echo four")).is_ok());
    }

    #[test]
    fn one_live_run_per_name_even_when_a_sync_brings_a_duplicate() {
        let w = world();
        let mut s = spec(&w, "here", "echo here");
        s.name = "post/reviews".into();
        let mine = queue(&w.j, s).unwrap();
        sign(&w, &mine, "aabbccddeeff");
        // A job with the same name arrives from another node's journal (queue alone never makes one).
        let mut theirs = mine.clone();
        theirs.id = "abcdef012345".into();
        theirs.title = "there".into();
        w.j.append(&Event::JobQueued { at: clock::now_iso(), job: theirs.clone() }).unwrap();
        let e = run_job(&w.j, &mine.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("held by 2 open jobs"), "{e}");
        set(&w.j, &theirs.id, State::Running, "praxis", "run started").unwrap();
        let e = run_job(&w.j, &mine.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("is live") && e.contains(&theirs.id), "{e}");
        assert!(!w.j.used("aabbccddeeff"), "a refused start does not use the signature");
        set(&w.j, &theirs.id, State::Done, "praxis", "exit 0").unwrap();
        assert!(run_job(&w.j, &mine.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
    }

    #[test]
    fn the_run_gate_refuses_a_name_start_run_is_running() {
        let w = world();
        let mut s = spec(&w, "here", "echo here");
        s.name = "land/home".into();
        let mine = queue(&w.j, s).unwrap();
        sign(&w, &mine, "aabbccddeef0");
        // start-run.sh is running land/home: its record says so and its pid is alive
        let c = crate::live::tests::waiting_child();
        crate::live::tests::record(&w.ctx.runs_dir, "20261210T120000Z-land-home", serde_json::json!({"name": "land/home", "kind": "LAND-home", "pid": c.id(), "state": "running"}));
        let e = run_job(&w.j, &mine.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("is live") && e.contains("start-run run 20261210T120000Z-land-home"), "{e}");
        assert!(!w.j.used("aabbccddeef0"), "a refused start does not use the signature");
        // the shell run ends without writing its end (its record still says running): it is stale, not live
        crate::live::tests::end(c);
        assert!(run_job(&w.j, &mine.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
    }

    #[test]
    fn a_sitting_runs_in_order_pauses_for_hands_and_resumes() {
        // The claim: start (script) -> approve on keeper (hands) -> finish (script).
        let w = world();
        let s = new_sitting(&w.j, "claim bounded-systems/x#7", "seat-a").unwrap();
        let step = |ord: u32, title: &str, script: Option<&str>, hands: Option<&str>| {
            let mut q = spec(&w, title, script.unwrap_or(""));
            q.script = script.map(|s| s.as_bytes().to_vec());
            q.hands = hands.map(String::from);
            q.sitting = Some(SittingRef { id: s.id.clone(), ord });
            queue(&w.j, q).unwrap()
        };
        let start = step(0, "start", Some("echo started"), None);
        let approve = step(1, "approve on keeper", None, Some("Approve the passkey on the keeper page"));
        let finish = step(2, "finish", Some("echo finished"), None);
        let snap = |w: &World| Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap(&w).sitting_state(&s.id), State::Waiting);

        // out of order is refused
        sign(&w, &finish, "f00000000001");
        assert!(run_job(&w.j, &finish.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string().contains("waits for earlier step"));

        sign(&w, &start, "a00000000001");
        assert!(run_job(&w.j, &start.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        let sn = snap(&w);
        assert_eq!(sn.state_of(&approve.id), State::AwaitingHands, "step 1 finishing hands the sitting to Bobby, it does not clear the row");
        assert_eq!(sn.q_awaiting_you(crate::fold::Page::first()).len(), 1);
        assert_eq!(sn.q_waiting(crate::fold::Page::first()).len(), 1, "the sitting is still on the list");

        sign(&w, &approve, "b00000000001");
        resume(&w.j, &approve.id, &w.ctx).unwrap();
        assert!(snap(&w).q_awaiting_you(crate::fold::Page::first()).is_empty());
        // `finish` was signed earlier and its window may be fine; its signature is still unused
        assert!(run_job(&w.j, &finish.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        assert_eq!(snap(&w).sitting_state(&s.id), State::Done);
        assert!(snap(&w).q_waiting(crate::fold::Page::first()).is_empty());
    }

    #[test]
    fn retiring_a_sitting_stops_its_steps_from_running_or_resuming() {
        let w = world();
        let s = new_sitting(&w.j, "withdrawn", "seat-a").unwrap();
        let mut q = spec(&w, "start", "echo started");
        q.sitting = Some(SittingRef { id: s.id.clone(), ord: 0 });
        let start = queue(&w.j, q).unwrap();
        let mut q = spec(&w, "approve on keeper", "");
        q.script = None;
        q.hands = Some("approve on keeper".into());
        q.sitting = Some(SittingRef { id: s.id.clone(), ord: 1 });
        let hands = queue(&w.j, q).unwrap();
        // Bobby signed both steps, then the sitting was withdrawn as a whole.
        sign(&w, &start, "a00000000001");
        sign(&w, &hands, "b00000000001");
        w.j.append(&Event::StateSet { at: clock::now_iso(), target: hands.id.clone(), state: State::AwaitingHands, by: "praxis".into(), reason: "waiting for Bobby".into() }).unwrap();
        retire(&w.j, &s.id, "claude-break-glass", "the plan changed").unwrap();
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).sitting_state(&s.id), State::Retired);

        let mut ran = vec![];
        let e = run_job(&w.j, &start.id, &w.ctx, &mut |_, l| ran.push(l.to_string())).map(|r| r.run.summary).unwrap_err().to_string();
        assert!(e.contains("retired") && e.contains("the plan changed"), "{e}");
        assert!(ran.is_empty(), "a step of a retired sitting printed {ran:?}");
        assert!(!w.j.used("a00000000001"), "the refusal does not use up the signature");
        let e = resume(&w.j, &hands.id, &w.ctx).unwrap_err().to_string();
        assert!(e.contains("retired"), "{e}");
        assert!(!w.j.used("b00000000001"));
    }

    #[test]
    fn a_hands_step_becomes_bobbys_turn_when_nothing_is_ahead_of_it() {
        let w = world();
        let hands = |q: &mut QueueSpec| {
            q.script = None;
            q.hands = Some("Press the key".into());
        };
        // standalone: nothing ahead of it at all
        let mut q = spec(&w, "press the key", "");
        hands(&mut q);
        let alone = queue(&w.j, q).unwrap();
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).state_of(&alone.id), State::AwaitingHands);
        sign(&w, &alone, "d00000000001");
        resume(&w.j, &alone.id, &w.ctx).unwrap();

        // in a sitting: the step ahead of it is retired rather than run
        let s = new_sitting(&w.j, "two steps", "seat-a").unwrap();
        let mut q0 = spec(&w, "first", "echo first");
        q0.sitting = Some(SittingRef { id: s.id.clone(), ord: 0 });
        let first = queue(&w.j, q0).unwrap();
        let mut q1 = spec(&w, "then press", "");
        hands(&mut q1);
        q1.sitting = Some(SittingRef { id: s.id.clone(), ord: 1 });
        let then = queue(&w.j, q1).unwrap();
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).state_of(&then.id), State::Waiting);
        retire(&w.j, &first.id, "seat-a", "not needed").unwrap();
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).state_of(&then.id), State::AwaitingHands);
    }

    #[test]
    fn resuming_a_step_that_is_not_awaiting_hands_does_not_use_up_the_signature() {
        let w = world();
        let mut q = spec(&w, "press the key", "");
        q.script = None;
        q.hands = Some("Press the key".into());
        let step = queue(&w.j, q).unwrap();
        // Whatever state it reached on queueing, make it plainly not Bobby's turn yet.
        set(&w.j, &step.id, State::Waiting, "test", "not yet").unwrap();
        sign(&w, &step, "c00000000001");
        let e = resume(&w.j, &step.id, &w.ctx).unwrap_err().to_string();
        assert!(e.contains("not waiting for hands yet"), "{e}");
        assert!(!w.j.used("c00000000001"), "a refused resume leaves Bobby's signature usable");
    }

    #[test]
    fn a_job_placed_on_another_node_does_not_run_here_and_nothing_is_consumed() {
        let w = world();
        let mut s = spec(&w, "elsewhere", "echo hi");
        s.runs_on = Some("orthrus".into());
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("placed on orthrus") && e.contains("test-node"), "{e}");
        assert!(!w.j.used("aabbccddeeff"));
        assert!(Snapshot::from_events(&w.j.load().unwrap()).q_job_runs(&job.id, crate::fold::Page::first()).is_empty(), "not even a refusal run: it was never this node's job");
        for ok in [Some("test-node"), Some("anywhere"), None] {
            let mut s = spec(&w, "here", "echo hi");
            s.runs_on = ok.map(String::from);
            let j2 = queue(&w.j, s).unwrap();
            assert!(check_placement(&j2, "test-node").is_ok(), "{ok:?}");
        }
    }

    /// Show speaks for the machine it runs on: a signed job that belongs to another machine reads `elsewhere`, in its
    /// window and after it, never "not started" and never with a start this node refuses. A job this node cannot run
    /// reads `does-not-hold` with the run's own reason.
    #[test]
    fn show_says_a_signed_job_of_another_machine_belongs_there() {
        let w = world();
        let state = |job: &Job| sign_state(&w.j, &Snapshot::from_events(&w.j.load().unwrap()), job, &w.ctx).unwrap();
        // Signed for another node.
        let mut s = spec(&w, "for orthrus", "echo hi");
        s.runs_on = Some("orthrus".into());
        let job = queue(&w.j, s).unwrap();
        assert_eq!(state(&job).as_str(), "unsigned");
        sign(&w, &job, "aabbccddeeff");
        let s = state(&job);
        let line = s.line(&job.id);
        assert_eq!(s.as_str(), "elsewhere", "{line}");
        assert!(line.contains("it belongs to machine orthrus, not this one. A start there is known here only after the next sync"), "{line}");
        assert!(!line.contains("not started") && !line.contains("praxis run"), "{line}");
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).is_err(), "the start show does not name is refused");
        assert!(!w.j.used("aabbccddeeff"));
        // The same sign after its window: a start there may have used it, so it is not "never started".
        let v = serde_json::json!({"id": "aabbccddeeff", "as":"bobby", "to": job.asker, "text": approval::intent_text(&job), "signed": {"at": clock::iso(clock::now_secs() - approval::TTL_SECS - 60), "verifier": "external-signer"}, "delivery": {"outcome":"written"}, "closed": null});
        fs::write(w.chitin.join("aabbccddeeff.json"), v.to_string()).unwrap();
        assert_eq!(state(&job).as_str(), "elsewhere", "{}", state(&job).line(&job.id));

        // Signed `anywhere`: this node may start it until the chooser places it on another.
        let mut s = spec(&w, "anywhere", "echo hi");
        s.runs_on = Some("anywhere".into());
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddee01");
        assert_eq!(state(&job).as_str(), "signed-not-started", "{}", state(&job).line(&job.id));
        w.j.append(&Event::JobPlaced { at: clock::now_iso(), job: job.id.clone(), node: "planar-1".into(), why: "chosen".into(), uses_checked: true }).unwrap();
        let line = state(&job).line(&job.id);
        assert!(state(&job).as_str() == "elsewhere" && line.contains("belongs to machine planar-1"), "{line}");

        // A job for this node that its limits refuse: the run's reason, and no start named.
        announce_node(&w.j, "test-node", Some(crate::place::NodeKind::Phobos), vec![], vec![], false).unwrap();
        let mut s = spec(&w, "a build", "echo hi");
        s.requires = Some(crate::model::Requires { work: vec!["build".into()], ..Default::default() });
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddee02");
        let line = state(&job).line(&job.id);
        assert!(state(&job).as_str() == "does-not-hold" && line.contains("cannot run on test-node") && !line.contains("What starts it"), "{line}");
    }

    #[test]
    fn a_heavy_job_is_refused_on_phobos_and_a_second_heavy_job_waits() {
        let w = world();
        announce_node(&w.j, "test-node", Some(crate::place::NodeKind::Phobos), vec![], vec![], false).unwrap();
        let heavy = |title: &str, work: &str| {
            let mut s = spec(&w, title, "echo ran");
            s.requires = Some(crate::model::Requires { work: vec![work.into()], ..Default::default() });
            queue(&w.j, s).unwrap()
        };
        let runs = |id: &str| Snapshot::from_events(&w.j.load().unwrap()).q_job_runs(id, crate::fold::Page::first()).len();
        // phobos takes no builds, compiles, tests, nix or large clones; nothing is consumed or recorded
        let build = heavy("a build", "build");
        sign(&w, &build, "b00000000001");
        let e = run_job(&w.j, &build.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("cannot run on test-node") && e.contains("no build work"), "{e}");
        assert!(!w.j.used("b00000000001") && runs(&build.id) == 0);
        // other heavy work runs here, one job at a time: the second waits with its signature unused
        let first = heavy("first", "heavy");
        let second = heavy("second", "heavy");
        set(&w.j, &first.id, State::Running, "praxis", "run started").unwrap();
        sign(&w, &second, "b00000000002");
        let e = run_job(&w.j, &second.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains(&format!("waits: heavy job {} is running on test-node", first.id)), "{e}");
        assert!(!w.j.used("b00000000002"));
        // light work does not wait for it
        let mut light = spec(&w, "light", "echo light");
        light.runs_on = Some("anywhere".into());
        let light = queue(&w.j, light).unwrap();
        sign(&w, &light, "b00000000003");
        assert!(run_job(&w.j, &light.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        let rep = Snapshot::from_events(&w.j.load().unwrap()).q_job_reports(&light.id, crate::fold::Page::first());
        assert!(rep[0].placement_reason.starts_with("chosen: test-node (phobos)") && rep[0].placement_reason.contains("nice 10, -j2"), "the choice is recorded: {}", rep[0].placement_reason);
        // once the first ends, the second runs on the same signature
        set(&w.j, &first.id, State::Done, "praxis", "done").unwrap();
        let r = run_job(&w.j, &second.id, &w.ctx, &mut |_, _| {}).unwrap();
        assert!(r.run.succeeded(), "{}", r.run.summary);
    }

    #[test]
    fn a_run_records_one_execution_report_on_this_node() {
        let w = world();
        let job = queue(&w.j, spec(&w, "reported", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap();
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        let reps = snap.q_job_reports(&job.id, crate::fold::Page::first());
        assert_eq!(reps.len(), 1);
        assert_eq!((reps[0].run.as_str(), reps[0].node.as_str()), (r.run.id.as_str(), "test-node"));
        assert!(reps[0].placement_reason.starts_with("manual: the manifest names boundary session"), "{}", reps[0].placement_reason);
        // a refused run has no execution to report
        let job2 = queue(&w.j, spec(&w, "unsigned", "echo hi")).unwrap();
        assert!(run_job(&w.j, &job2.id, &w.ctx, &mut |_, _| {}).is_err());
        assert!(Snapshot::from_events(&w.j.load().unwrap()).q_job_reports(&job2.id, crate::fold::Page::first()).is_empty());
    }

    #[test]
    fn announcing_a_node_records_what_this_machine_is_and_validates_names() {
        let w = world();
        let n = announce_node(&w.j, "test.node-1", None, vec!["tag:mac-node".into()], vec!["signing".into()], true).unwrap();
        assert_eq!((n.os.as_str(), n.arch.as_str()), (std::env::consts::OS, std::env::consts::ARCH));
        assert!(n.online && n.has_gui_session && !n.os_version.is_empty());
        announce_node(&w.j, "test.node-1", None, vec![], vec![], false).unwrap();
        let nodes = Snapshot::from_events(&w.j.load().unwrap()).q_nodes(crate::fold::Page::first());
        assert_eq!(nodes.len(), 1, "a second announcement replaces the first");
        assert!(!nodes[0].has_gui_session);
        assert!(announce_node(&w.j, "bad name", None, vec![], vec![], false).is_err());
        assert!(announce_node(&w.j, "ok", None, vec!["a b".into()], vec![], false).is_err());
    }

    struct Counting(std::rc::Rc<std::cell::Cell<u32>>);
    impl SecretSource for Counting {
        fn get(&self, _item: &str) -> Result<String> {
            self.0.set(self.0.get() + 1);
            Ok("s3cret-value".into())
        }
    }

    #[test]
    fn secrets_are_fetched_only_after_approval_and_never_burn_a_signature_when_missing() {
        let mut w = world();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        w.ctx.secret_source = Box::new(Counting(calls.clone()));
        let mut s = spec(&w, "needs a token", "echo \"tok=$PRAXIS_SECRET_OP_ITEM\"");
        s.secrets = vec!["op-item".into()];
        let job = queue(&w.j, s).unwrap();
        // not signed: 1Password is not asked at all
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string().starts_with("NOT-APPROVED"));
        assert_eq!(calls.get(), 0, "an unapproved job must not make 1Password prompt");
        // signed but the item cannot be found: the signature is not used up
        sign(&w, &job, "aabbccddeeff");
        w.ctx.secret_source = Box::new(crate::secrets::tests::Fake(BTreeMap::new()));
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("op-item"), "{e}");
        assert!(!w.j.used("aabbccddeeff"));
        // found: runs, output scrubbed, nothing secret in the journal
        w.ctx.secret_source = Box::new(Counting(calls.clone()));
        let mut lines = vec![];
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap();
        assert!(r.run.succeeded(), "{}", r.run.summary);
        assert_eq!(calls.get(), 1);
        assert_eq!(lines, vec!["tok=***"]);
        let journal_text = fs::read_to_string(w.j.dir().join("events.jsonl")).unwrap();
        assert!(!journal_text.contains("s3cret-value"));
    }

    /// A secret source that stands for a 1Password prompt left open: while it waits, the job is retired.
    struct RetiredWhileWaiting(Journal, String);
    impl SecretSource for RetiredWhileWaiting {
        fn get(&self, _item: &str) -> Result<String> {
            retire(&self.0, &self.1, "seat-a", "changed my mind").unwrap();
            Ok("s3cret-value".into())
        }
    }

    #[test]
    fn a_job_retired_while_its_secrets_were_being_fetched_does_not_run() {
        let mut w = world();
        let mut s = spec(&w, "needs a token", "echo ran");
        s.secrets = vec!["op-item".into()];
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddeeff");
        w.ctx.secret_source = Box::new(RetiredWhileWaiting(Journal::open(w.j.dir()).unwrap(), job.id.clone()));
        let mut lines = vec![];
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).map(|r| r.run.summary).unwrap_err().to_string();
        assert!(e.contains("retired") && e.contains("changed my mind"), "{e}");
        assert!(lines.is_empty(), "the retired job printed {lines:?}");
        assert!(!w.j.used("aabbccddeeff"), "the signature is not used up by a run that did not start");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.state_of(&job.id), State::Retired);
        assert!(snap.q_job_runs(&job.id, crate::fold::Page::first()).iter().all(|r| r.is_refusal()), "only the refusal is on the record");
    }

    /// A secret source that stands for a 1Password prompt left open: while it waits, a sync gives the job to another
    /// node (the real `dispatch`, which takes the start lock, so it also shows that no start holds it here).
    struct DispatchedWhileWaiting(Journal, String);
    impl SecretSource for DispatchedWhileWaiting {
        fn get(&self, _item: &str) -> Result<String> {
            crate::nodesync::push_request(&self.0, &self.1).unwrap();
            Ok("s3cret-value".into())
        }
    }

    #[test]
    fn a_job_given_to_another_node_while_its_secrets_were_being_fetched_does_not_run_here() {
        let mut w = world();
        // Both nodes can run it; the chooser takes a planar node before an exe one.
        announce_node(&w.j, "test-node", Some(crate::place::NodeKind::Exe), vec![], vec![], false).unwrap();
        announce_node(&w.j, "planar-1", Some(crate::place::NodeKind::Planar), vec![], vec![], false).unwrap();
        let mut s = spec(&w, "needs a token", "echo ran");
        s.secrets = vec!["op-item".into()];
        s.runs_on = Some("anywhere".into());
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddeeff");
        w.ctx.secret_source = Box::new(DispatchedWhileWaiting(Journal::open(w.j.dir()).unwrap(), "planar-1".into()));
        let mut lines = vec![];
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).map(|r| r.run.summary).unwrap_err().to_string();
        assert!(e.contains("placed by the chooser on planar-1 and this node is test-node"), "{e}");
        assert!(lines.is_empty(), "the job ran here: {lines:?}");
        assert!(!w.j.used("aabbccddeeff"), "the sign is left for the node the job was given to");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.placement(&job.id).map(|(n, _)| n), Some("planar-1"));
        assert!(snap.consumed.is_empty() && snap.starts.is_empty() && snap.state_of(&job.id) == State::Waiting);
        assert!(snap.q_job_runs(&job.id, crate::fold::Page::first()).iter().all(|r| r.is_refusal()), "only the refusal is on the record");
    }

    fn sign_for(w: &World, job: &Job, id: &str, mode: Mode) {
        let v = serde_json::json!({"id": id, "as":"bobby", "to": job.asker, "text": approval::intent_text_for(job, mode), "signed": {"at": clock::iso(clock::now_secs()), "verifier": "external-signer"}, "delivery": {"outcome":"written"}, "closed": null});
        fs::write(w.chitin.join(format!("{id}.json")), v.to_string()).unwrap();
    }

    #[test]
    fn a_dry_run_changes_nothing_and_ends_with_the_line_that_applies_it() {
        let mut w = world();
        let mut s = spec(&w, "dry", "echo \"mode=$PRAXIS_MODE\"");
        s.dry_mode = true;
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddeeff");
        w.ctx.apply = false;
        let mut lines = vec![];
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap();
        assert!(r.run.succeeded() && r.run.dry, "{}", r.run.summary);
        assert_eq!(lines, vec!["mode=dry"]);
        assert_eq!(r.apply_line.as_deref(), Some(format!("praxis run {} --apply", job.name).as_str()));
        assert!(!w.j.used("aabbccddeeff"), "a dry run does not use the signature up");
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).state_of(&job.id), State::Waiting, "a dry run does not move the job");

        w.ctx.apply = true;
        let mut lines = vec![];
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap();
        assert!(r.run.succeeded() && !r.run.dry && r.apply_line.is_none());
        assert_eq!(lines, vec!["mode=apply"]);
        assert!(w.j.used("aabbccddeeff"));
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).state_of(&job.id), State::Done);
    }

    /// An unreadable sign ledger refuses the start as UNREADABLE, end to end. The mapping: `sign_use` gives
    /// `Use::Unreadable` with the read error, `admit` refuses it first, `gate` carries the refusal; the script never
    /// runs, nothing is used up, and no new sign is asked for.
    #[test]
    fn an_unreadable_sign_ledger_refuses_the_start_as_unreadable() {
        let w = world();
        let job = queue(&w.j, spec(&w, "plain", "echo ran")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        // the ledger directory becomes a file: every lookup under it fails with ENOTDIR, which is not "not found"
        fs::remove_dir_all(w.j.dir().join("consumed")).unwrap();
        fs::write(w.j.dir().join("consumed"), b"x").unwrap();
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        let intents = approval::find_intents(&w.chitin, &job.id).unwrap();
        assert_eq!(intents.len(), 1);
        assert!(w.j.is_consumed(&intents[0].use_key(&job.id)).is_err(), "the ledger lookup errs");
        assert!(matches!(sign_use(&w.j, &snap, &job, &intents[0]), approval::Use::Unreadable(_)));
        let mut lines = vec![];
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap_err().to_string();
        assert!(e.starts_with("UNREADABLE: cannot tell whether approval aabbccddeeff was used") && !e.contains("sign again"), "{e}");
        assert!(lines.is_empty(), "the script ran: {lines:?}");
        assert!(matches!(signature(&w.j, &job, &w.ctx).unwrap(), Err(Refusal::Unreadable(_))), "show reads the same refusal");
    }

    #[test]
    fn a_job_without_a_dry_mode_is_not_run_dry() {
        let mut w = world();
        let mut s = spec(&w, "plain", "echo ran");
        s.inputs = vec![InputSpec { name: "WHO".into(), kind: crate::model::InputKind::Text }];
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddeeff");
        w.ctx.apply = false;
        w.ctx.inputs.insert("WHO".into(), "it's me".into());
        let mut lines = vec![];
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap_err().to_string();
        assert!(e.contains("declares no dry mode"), "{e}");
        let want = format!(
            "job {id} declares no dry mode (queue --dry-mode, or a `# praxis-dry-mode: yes` line near the top of the script for start-script and imports), so a dry run would not be safe and its script was not run. Read it (praxis show {id}), then apply with: praxis run {} --apply --input $'WHO=it\\'s me'",
            job.name,
            id = job.id
        );
        assert_eq!(e, want, "the whole line, so a hostile prefix or a second line fails it");
        assert!(lines.is_empty(), "the script ran: {lines:?}");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert!(snap.q_job_runs(&job.id, crate::fold::Page::first()).is_empty());
        assert_eq!(snap.state_of(&job.id), State::Waiting);
        assert!(!w.j.used("aabbccddeeff"));
    }

    #[test]
    fn an_apply_is_refused_on_a_dry_signature() {
        let mut w = world();
        let mut s = spec(&w, "dry", "echo \"mode=$PRAXIS_MODE\"");
        s.dry_mode = true;
        let job = queue(&w.j, s).unwrap();
        sign_for(&w, &job, "aabbccddeeff", Mode::Dry);
        w.ctx.apply = false;
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        w.ctx.apply = true;
        let mut lines = vec![];
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap_err().to_string();
        assert!(e.contains("MODE"), "{e}");
        assert!(lines.is_empty());
        assert!(!w.j.used("aabbccddeeff"));
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).state_of(&job.id), State::Waiting);
    }

    #[test]
    fn a_start_is_checked_at_once_and_the_run_keeps_the_id_it_was_given() {
        let mut w = world();
        let job = queue(&w.j, spec(&w, "a", "echo hi")).unwrap();
        let e = check_start(&w.j, &job.id, &w.ctx).unwrap_err().to_string();
        assert!(e.starts_with("NOT-APPROVED"), "{e}");
        assert!(Snapshot::from_events(&w.j.load().unwrap()).q_job_runs(&job.id, crate::fold::Page::first())[0].is_refusal(), "the refusal is on the record");
        sign(&w, &job, "aabbccddeeff");
        check_start(&w.j, &job.id, &w.ctx).unwrap();
        assert!(!w.j.used("aabbccddeeff"), "checking a start uses nothing up");
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).state_of(&job.id), State::Waiting);
        w.ctx.run_id = Some("0123456789ab".into());
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap();
        assert_eq!(r.run.id, "0123456789ab", "the run records under the id its start printed");
        assert!(Snapshot::from_events(&w.j.load().unwrap()).q_job_runs(&job.id, crate::fold::Page::first()).iter().any(|x| x.id == "0123456789ab"));
    }

    #[test]
    fn every_run_is_registered_with_what_who_where_and_its_end() {
        let mut w = world();
        let mut s = spec(&w, "a", "echo hi");
        s.inputs = vec![InputSpec { name: "WHO".into(), kind: crate::model::InputKind::Word }];
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddeeff");
        w.ctx.caller_env.insert("CHITIN_TITLE".into(), "seat-b".into());
        w.ctx.inputs.insert("WHO".into(), "bobby".into());
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap();
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.starts.len(), 1);
        let st = &snap.starts[0];
        assert_eq!((st.id.as_str(), st.job.as_str(), st.name.as_str()), (r.run.id.as_str(), job.id.as_str(), job.name.as_str()));
        assert_eq!(st.command, format!("praxis run {} --apply --input 'WHO=<input>'", job.name), "input values are blanked");
        assert_eq!((st.owner.as_str(), st.node.as_str(), st.boundary, st.pid, st.dry), ("seat-b", "test-node", Boundary::Session, std::process::id(), false));
        assert!(!st.started_at.is_empty() && st.log.is_empty(), "a foreground run has no log file");
        assert_eq!(snap.run_end(&st.id).map(|x| x.end_state()), Some(crate::model::RunState::Done));
        assert!(snap.open_starts().is_empty());
        assert_eq!(owner_of(&[("USER".to_string(), "u".to_string())].into()).unwrap(), "user:u", "without a seat, the login user, never read as a seat");
        assert_eq!(owner_of(&[("USER".to_string(), "bobby".to_string())].into()).unwrap(), "user:bobby", "USER=bobby is not the seat bobby");
        assert!(owner_of(&[("CHITIN_TITLE".to_string(), "bobby".to_string())].into()).is_err(), "CHITIN_TITLE=bobby is refused");
    }

    #[test]
    fn a_start_under_a_refused_name_uses_nothing_up_and_records_nothing() {
        let mut w = world();
        let job = queue(&w.j, spec(&w, "a", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let before = w.j.load().unwrap().len();
        w.ctx.caller_env.insert("CHITIN_TITLE".into(), "bobby".into());
        let mut lines = vec![];
        for e in [check_start(&w.j, &job.id, &w.ctx).unwrap_err(), run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).map(|r| r.run.summary).unwrap_err()] {
            assert!(e.to_string().contains("bobby is the signer"), "{e}");
        }
        assert!(lines.is_empty(), "the script ran: {lines:?}");
        assert!(!w.j.used("aabbccddeeff"), "the approval is unused");
        assert_eq!(w.j.load().unwrap().len(), before, "nothing is on the record");
        // The same approval still starts the job for a seat that may ask.
        w.ctx.caller_env.insert("CHITIN_TITLE".into(), "seat-b".into());
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        assert_eq!(Snapshot::from_events(&w.j.load().unwrap()).starts[0].owner, "seat-b");
    }

    /// Asks to stop run `key`, recorded with the bare login "u" as its owner and running as `c`: another login, a seat
    /// and the refused name may not, and stop nothing; the login "u" may.
    fn only_the_same_login_stops(w: &World, key: &str, mut c: std::process::Child) {
        let pid = c.id();
        // Kept open, so the child waits on it until it is stopped; reaped as it ends, so its pid is then gone.
        let stdin = c.stdin.take();
        let reaper = std::thread::spawn(move || c.wait().unwrap());
        let as_caller = |k: &str, v: &str| stop(&w.j, key, "test-node", &[(k.to_string(), v.to_string())].into(), &w.ctx.runs_dir);
        for (k, v, why) in [("USER", "v", "only its owner may stop"), ("CHITIN_TITLE", "seat-b", "only its owner may stop"), ("CHITIN_TITLE", "user:u", "a seat name has only"), ("CHITIN_TITLE", "bobby", "bobby is the signer")] {
            let e = as_caller(k, v).unwrap_err().to_string();
            assert!(e.contains(why), "{k}={v}: {e}");
            assert!(pid_alive(pid), "{k}={v} stopped it");
        }
        as_caller("USER", "u").unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(reaper.join().unwrap().signal(), Some(15), "stopped by SIGTERM");
        drop(stdin);
    }

    #[test]
    fn a_run_recorded_with_a_bare_login_is_stopped_by_that_login_only() {
        let w = world();
        let job = queue(&w.j, spec(&w, "a", "echo hi")).unwrap();
        let c = crate::live::tests::waiting_child();
        let start = RunStart { id: "aaaaaaaaaaaa".into(), job: job.id.clone(), name: job.name.clone(), command: "praxis run x --apply".into(), owner: "u".into(), dry: false, node: "test-node".into(), boundary: Boundary::Session, pid: c.id(), log: String::new(), started_at: clock::now_iso() };
        w.j.append(&Event::RunStarted { at: clock::now_iso(), start }).unwrap();
        only_the_same_login_stops(&w, "aaaaaaaaaaaa", c);
        assert!(Snapshot::from_events(&w.j.load().unwrap()).run_end("aaaaaaaaaaaa").is_some(), "its end is on the record");
    }

    #[test]
    fn a_start_run_record_with_a_bare_login_is_stopped_by_that_login_only() {
        let w = world();
        let c = crate::live::tests::waiting_child();
        crate::live::tests::record(&w.ctx.runs_dir, "20261210T120000Z-land-home", serde_json::json!({"id": "20261210T120000Z-land-home", "name": "land/home", "kind": "LAND-home", "pid": c.id(), "state": "running", "started": "2026-12-10T12:00:00Z", "owner": "u", "mode": "apply"}));
        only_the_same_login_stops(&w, "20261210T120000Z-land-home", c);
    }

    #[test]
    fn a_run_whose_process_died_without_an_end_is_marked_stale() {
        let w = world();
        let job = queue(&w.j, spec(&w, "a", "echo hi")).unwrap();
        // a process that has come and gone
        let mut gone = std::process::Command::new("/bin/sh").args(["-c", "exit 0"]).spawn().unwrap();
        let dead = gone.id();
        gone.wait().unwrap();
        let start = |id: &str, pid: u32, node: &str| RunStart { id: id.into(), job: job.id.clone(), name: job.name.clone(), command: "praxis run x --apply".into(), owner: "seat-a".into(), dry: false, node: node.into(), boundary: Boundary::Session, pid, log: String::new(), started_at: clock::now_iso() };
        for s in [start("aaaaaaaaaaaa", dead, "test-node"), start("bbbbbbbbbbbb", std::process::id(), "test-node"), start("cccccccccccc", dead, "elsewhere")] {
            w.j.append(&Event::RunStarted { at: clock::now_iso(), start: s }).unwrap();
        }
        set(&w.j, &job.id, State::Running, "praxis", "run started").unwrap();
        assert_eq!(mark_stale(&w.j, "test-node").unwrap(), vec!["aaaaaaaaaaaa".to_string()], "only the dead one on this node");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        let end = snap.run_end("aaaaaaaaaaaa").unwrap();
        assert_eq!(end.end_state(), crate::model::RunState::Stale);
        assert!(end.summary.contains(&format!("pid {dead}")), "{}", end.summary);
        assert_eq!(snap.state_of(&job.id), State::Failed, "the job is not left Running for good");
        assert!(snap.run_end("bbbbbbbbbbbb").is_none() && snap.run_end("cccccccccccc").is_none());
        assert!(mark_stale(&w.j, "test-node").unwrap().is_empty(), "marked once");
    }

    #[test]
    fn a_run_is_registered_before_its_job_is_set_running() {
        // A crash between the two must leave an open start that mark_stale ends, never a Running job with no start.
        let w = world();
        let job = queue(&w.j, spec(&w, "a", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        let ev = w.j.load().unwrap();
        let started = ev.iter().position(|e| matches!(e, Event::RunStarted { .. })).expect("registered");
        let running = ev.iter().position(|e| matches!(e, Event::StateSet { state: State::Running, .. })).expect("set running");
        assert!(started < running, "RunStarted at {started} must come before Running at {running}");
    }

    #[test]
    fn a_start_waits_for_the_start_lock_so_two_starts_cannot_both_pass_the_gate() {
        let w = world();
        let job = queue(&w.j, spec(&w, "a", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let dir = w.j.dir().to_path_buf();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let j = Journal::open(dir).unwrap();
            let held = start_lock(&j).unwrap();
            locked_tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(400));
            let registered_while_held = j.load().unwrap().iter().any(|e| matches!(e, Event::RunStarted { .. }));
            drop(held);
            registered_while_held
        });
        locked_rx.recv().unwrap();
        assert!(run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        assert!(!holder.join().unwrap(), "a start registered itself while another start held the lock");
    }

    #[test]
    fn a_dry_run_gets_no_secret_and_holds_its_name_while_it_runs() {
        let mut w = world();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        w.ctx.secret_source = Box::new(Counting(calls.clone()));
        let mut s = spec(&w, "needs a token", "echo \"tok=$PRAXIS_SECRET_OP_ITEM\"");
        s.secrets = vec!["op-item".into()];
        s.dry_mode = true;
        let job = queue(&w.j, s).unwrap();
        sign(&w, &job, "aabbccddeeff");
        w.ctx.apply = false;
        let mut lines = vec![];
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap();
        assert!(r.run.succeeded() && r.run.dry, "{}", r.run.summary);
        assert_eq!(calls.get(), 0, "a dry run must not fetch a secret");
        assert_eq!(lines, vec!["tok="], "a dry run sees an empty placeholder");
        // A dry run still going (its process alive, no end) holds the name: an apply of it waits.
        let st = RunStart { id: "dddddddddddd".into(), job: job.id.clone(), name: job.name.clone(), command: "praxis run x".into(), owner: "seat-a".into(), dry: true, node: "test-node".into(), boundary: Boundary::Session, pid: std::process::id(), log: String::new(), started_at: clock::now_iso() };
        w.j.append(&Event::RunStarted { at: clock::now_iso(), start: st }).unwrap();
        w.ctx.apply = true;
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("is live") && e.contains("dddddddddddd") && e.contains("dry"), "{e}");
        assert!(!w.j.used("aabbccddeeff"), "a refused start does not use the signature");
    }

    #[test]
    fn the_run_list_is_newest_first_one_plain_line_each_name_first() {
        let mut w = world();
        let mut s = spec(&w, "a", "echo first\necho \"mode=$PRAXIS_MODE\"");
        s.dry_mode = true;
        let a = queue(&w.j, s).unwrap();
        sign(&w, &a, "aabbccddeeff");
        w.ctx.apply = false;
        run_job(&w.j, &a.id, &w.ctx, &mut |_, _| {}).unwrap();
        w.ctx.apply = true;
        run_job(&w.j, &a.id, &w.ctx, &mut |_, _| {}).unwrap();
        let c = queue(&w.j, spec(&w, "c", "echo oops\nexit 3")).unwrap();
        sign(&w, &c, "112233445566");
        run_job(&w.j, &c.id, &w.ctx, &mut |_, _| {}).unwrap();
        let b = queue(&w.j, spec(&w, "b", "echo hi")).unwrap();
        assert!(run_job(&w.j, &b.id, &w.ctx, &mut |_, _| {}).is_err(), "unsigned: a refusal, which is not a run in the list");
        // a run still going, with its log so far
        let log = w._t.path().join("live.log");
        fs::write(&log, "working\nstep 2\n\n").unwrap();
        let live = RunStart { id: "bbbbbbbbbbbb".into(), job: b.id.clone(), name: b.name.clone(), command: "praxis run x --apply".into(), owner: "seat-a".into(), dry: false, node: "test-node".into(), boundary: Boundary::Session, pid: std::process::id(), log: log.to_string_lossy().into(), started_at: clock::now_iso() };
        w.j.append(&Event::RunStarted { at: clock::now_iso(), start: live }).unwrap();

        let rows = runs(&w.j, "test-node", crate::fold::Page::first(), &w._t.path().join("runs")).unwrap();
        let lines: Vec<String> = rows.iter().map(run_list_line).collect();
        assert_eq!(lines.len(), 4, "{lines:#?}");
        assert_eq!(lines[0], format!("{}: running, apply, on test-node (session), run bbbbbbbbbbbb; last line: step 2", b.name));
        assert!(lines[1].starts_with(&format!("{}: done, exit 3, apply, on test-node (session), run ", c.name)) && lines[1].ends_with("; last line: oops"), "{}", lines[1]);
        assert!(lines[2].starts_with(&format!("{}: done, apply, ", a.name)) && lines[2].ends_with("; last line: mode=apply"), "{}", lines[2]);
        assert!(lines[3].starts_with(&format!("{}: done, dry, ", a.name)) && lines[3].ends_with("; last line: mode=dry"), "{}", lines[3]);
        assert!(lines.iter().all(|l| !l.contains('\n') && !l.contains('\t') && !l.contains('|')), "plain lines, no table");
    }

    #[test]
    fn a_real_successful_run_retires_its_imported_script_into_retired_once() {
        let mut w = world();
        let dir = w._t.path().join("fleet-decisions");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("land-x.sh"), "#!/bin/sh\n# job: land/x\n# from: seat-a\necho landed\n").unwrap();
        fs::write(dir.join("land-f.sh"), "#!/bin/sh\n# job: land/f\n# from: seat-a\nexit 3\n").unwrap();
        let (jobs, skipped) = crate::import::import_declared(&w.j, &dir, &crate::name::tests::spec()).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let (f, x) = (&jobs[0], &jobs[1]);
        assert_eq!((f.name.as_str(), x.name.as_str()), ("land/f", "land/x"));
        sign(&w, x, "aaaaaaaaaaaa");
        sign(&w, f, "bbbbbbbbbbbb");

        // a dry run: an imported script declares no dry mode, so it does not run, and nothing moves
        w.ctx.apply = false;
        assert!(run_job(&w.j, &x.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string().contains("declares no dry mode"));
        assert!(dir.join("land-x.sh").exists() && !dir.join("retired").exists());

        // a real run that fails retires nothing
        w.ctx.apply = true;
        let r = run_job(&w.j, &f.id, &w.ctx, &mut |_, _| {}).unwrap();
        assert!(!r.run.succeeded() && r.script.is_empty(), "{:?}", r.script);
        assert!(dir.join("land-f.sh").exists() && !dir.join("retired/land-f.sh").exists());

        // the first real successful run retires the script, records the move with the run, and says so
        let r = run_job(&w.j, &x.id, &w.ctx, &mut |_, _| {}).unwrap();
        assert!(r.run.succeeded(), "{}", r.run.summary);
        assert_eq!(r.script.len(), 1, "{:?}", r.script);
        assert!(r.script[0].starts_with("retired ") && r.script[0].contains(&format!("after run {}", r.run.id)), "{}", r.script[0]);
        assert!(!dir.join("land-x.sh").exists());
        assert_eq!(fs::read_to_string(dir.join("retired/land-x.sh")).unwrap(), "#!/bin/sh\n# job: land/x\n# from: seat-a\necho landed\n");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.state_of(&x.id), State::Done);
        let rec = snap.script_retired_by(&r.run.id).expect("the move is in the run's record");
        assert!(rec.from.ends_with("fleet-decisions/land-x.sh") && rec.to.ends_with("fleet-decisions/retired/land-x.sh"), "{rec:?}");
        assert!(crate::import::retire_scripts(&w.j, None, true).unwrap().is_empty(), "once");
    }

    #[test]
    fn a_session_start_cannot_use_bobbys_approval_and_the_run_records_its_starter() {
        let mut w = world();
        let job = queue(&w.j, spec(&w, "a", "echo ran")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let bobby = w.ctx.starter.clone();
        // same account, no controlling terminal: how a desktop session, a LaunchAgent or a seat starts things
        w.ctx.starter = Starter { uid: bobby.uid, terminal: None, serve: None };
        let mut lines = vec![];
        let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap_err().to_string();
        assert!(e.starts_with("START") && e.contains("no terminal"), "{e}");
        assert!(lines.is_empty() && !w.j.used("aabbccddeeff"), "nothing ran and the approval is still Bobby's");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.state_of(&job.id), State::Waiting);
        let tried = snap.q_job_runs(&job.id, crate::fold::Page::first());
        assert_eq!(tried[0].started_by.as_ref(), Some(&w.ctx.starter), "the refusal records who tried");
        // the start the text names uses it, and the run says who started it
        w.ctx.starter = bobby.clone();
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap();
        assert!(r.run.succeeded(), "{}", r.run.summary);
        assert_eq!((r.run.approval.as_deref(), r.run.started_by.as_ref()), (Some("aabbccddeeff"), Some(&bobby)));
    }

    #[test]
    fn a_job_signed_to_start_on_signing_is_started_by_the_serve_pass_exactly_once_and_a_hands_on_one_never() {
        let mut w = world();
        let bobby = w.ctx.starter.clone();
        let pass = Starter { uid: approval::own_uid(), terminal: None, serve: Some("test-node".into()) };
        let hands_on = queue(&w.j, spec(&w, "by hand", "echo by-hand")).unwrap();
        let mut s = spec(&w, "from the phone", "echo from-the-phone");
        s.start_on_sign = Some("test-node".into());
        let phone = queue(&w.j, s).unwrap();
        assert!(review(&phone).as_str().contains("praxis serve-starts on test-node starts it") && review(&hands_on).as_str().contains("by Bobby at a terminal"), "the review shows the start before it is signed");
        // only the node's serve pass runs a look
        assert!(serve_starts(&w.j, &w.ctx, &mut |_, _| {}).unwrap_err().to_string().contains("serve pass"));
        w.ctx.starter = pass.clone();
        let mut lines = vec![];
        // before he signs: nothing starts, no refusal is recorded, and the look says why it waits
        let look = serve_starts(&w.j, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap();
        assert!(look.started.is_empty() && lines.is_empty());
        assert_eq!(look.left.len(), 1, "only the job signed to start here is looked at: {:?}", look.left);
        assert!(look.left[0].0 == phone.id && look.left[0].1.starts_with("NOT-APPROVED"), "{:?}", look.left);
        let log = look.lines("test-node", "when chitin's jobs dir changes");
        assert!(log[0].starts_with("serve-starts on test-node: looked at ") && log[0].ends_with("next look when chitin's jobs dir changes"), "{log:?}");
        assert!(log[1].starts_with(&format!("  left {}: NOT-APPROVED", phone.id)) && log[1].ends_with("looks again when chitin's jobs dir changes"), "{log:?}");
        assert!(Snapshot::from_events(&w.j.load().unwrap()).runs.is_empty());

        // his signatures arrive: chitin writes its job files
        sign(&w, &hands_on, "aabbccddeeff");
        sign(&w, &phone, "112233445566");
        // Bobby's own terminal start cannot use the approval he signed for the serve pass, and uses nothing up
        w.ctx.starter = bobby.clone();
        let e = run_job(&w.j, &phone.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.starts_with("START") && e.contains("serve-starts on test-node"), "{e}");
        assert!(!w.j.used("112233445566"));
        w.ctx.starter = pass.clone();
        let look = serve_starts(&w.j, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap();
        assert_eq!(look.started.len(), 1, "{look:?}");
        assert_eq!(look.started[0].0, phone.id);
        let run = &look.started[0].1.as_ref().unwrap().run;
        assert!(run.succeeded(), "{}", run.summary);
        assert_eq!((run.approval.as_deref(), run.started_by.as_ref()), (Some("112233445566"), Some(&pass)));
        assert_eq!(lines, vec!["from-the-phone"]);
        // the path watch fires again: nothing more starts
        let again = serve_starts(&w.j, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap();
        assert!(again.started.is_empty() && again.left.is_empty(), "{again:?}");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.state_of(&phone.id), State::Done);
        let runs = snap.q_job_runs(&phone.id, crate::fold::Page::first());
        assert_eq!(runs.iter().filter(|r| !r.is_refusal()).count(), 1, "exactly one execution: {runs:?}");
        assert!(runs.iter().any(|r| r.is_refusal() && r.summary.contains("START")), "the terminal attempt is on the record as a refusal");
        assert_eq!(lines.len(), 1);
        // the job signed for a terminal start was never started by the pass; its approval is still Bobby's
        assert_eq!(snap.state_of(&hands_on.id), State::Waiting);
        assert!(snap.q_job_runs(&hands_on.id, crate::fold::Page::first()).is_empty() && !w.j.used("aabbccddeeff"));
        w.ctx.starter = bobby;
        assert!(run_job(&w.j, &hands_on.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded(), "and Bobby starts it at a terminal");
    }

    #[test]
    fn a_job_signed_for_the_agent_gets_the_socket_and_nothing_else() {
        let mut w = world();
        // A stand-in agent socket that nobody answers on; no key exists anywhere in this test.
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("agent.sock");
        let agent = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        w.ctx.caller_env.insert("SSH_AUTH_SOCK".into(), sock.to_string_lossy().into());
        w.ctx.caller_env.insert("GITHUB_TOKEN".into(), "caller-secret".into());
        let script = "echo \"sock=$SSH_AUTH_SOCK\"; echo \"token=$GITHUB_TOKEN\"";
        let plain = queue(&w.j, spec(&w, "plain", script)).unwrap();
        sign(&w, &plain, "aabbccddeeff");
        let mut lines = vec![];
        assert!(run_job(&w.j, &plain.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap().run.succeeded());
        assert_eq!(lines, vec!["sock=", "token="], "not signed for it: the socket is stripped, as before");

        let mut s = spec(&w, "with the agent", script);
        s.agent = true;
        let with = queue(&w.j, s).unwrap();
        assert!(review(&with).as_str().contains("Bobby's ssh agent socket is passed in"), "the review shows it before it is signed");
        // Bobby's signature on the same job without the agent does not cover it
        let mut without = with.clone();
        without.manifest.agent = false;
        sign(&w, &without, "112233445566");
        let e = run_job(&w.j, &with.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.starts_with("BIND-DIGEST"), "{e}");
        sign(&w, &with, "223344556677");
        let mut lines = vec![];
        assert!(run_job(&w.j, &with.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap().run.succeeded());
        assert_eq!(lines, vec![format!("sock={}", sock.display()), "token=".to_string()], "the socket and nothing else of the caller's");

        // signed for it, but no agent here: refused before anything is used up
        drop(agent);
        fs::remove_file(&sock).unwrap();
        let mut s = spec(&w, "agent gone", script);
        s.agent = true;
        let gone = queue(&w.j, s).unwrap();
        sign(&w, &gone, "334455667788");
        let e = run_job(&w.j, &gone.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("no agent socket here"), "{e}");
        assert!(!w.j.used("334455667788"));
    }

    #[test]
    fn a_signed_batch_runs_each_safe_job_once_in_order_and_leaves_the_widening_to_its_own_signature() {
        let w = world();
        let s = new_sitting(&w.j, "two claims", "seat-a").unwrap();
        // safe: a claim in the sandbox, pinned, no network, no secrets, no agent
        let claim = |title: &str, script: &str, boundary: Boundary| {
            let mut q = spec(&w, title, script);
            q.kind = "claim".into();
            q.boundary = Some(boundary);
            q.reason = None;
            q.path = vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin".into()];
            q
        };
        let safe = |title: &str, script: &str, ord: u32| {
            let mut q = claim(title, script, Boundary::Sandbox);
            q.sitting = Some(SittingRef { id: s.id.clone(), ord });
            queue(&w.j, q).unwrap()
        };
        let first = safe("first", "echo first", 0);
        let second = safe("second", "echo second", 1);
        let wide = queue(&w.j, spec(&w, "wide", "echo wide")).unwrap();
        // a claim at its kind's own boundary none: undeclared, so never batched
        let undeclared = queue(&w.j, claim("undeclared", "echo undeclared", Boundary::None)).unwrap();
        let b = queue_batch(&w.j, &[second.id.clone(), first.id.clone(), wide.id.clone(), undeclared.id.clone()]).unwrap();
        assert_eq!(b.jobs.len(), 2);
        assert_eq!(b.left_out.iter().map(|(j, r)| (j.id.clone(), r.clone())).collect::<Vec<_>>(), vec![(wide.id.clone(), vec![crate::widening::Widening::Uncontained]), (undeclared.id.clone(), vec![crate::widening::Widening::Undeclared])]);
        assert!(review(&first).as_str().contains("nothing: it may share one signature") && review(&wide).as_str().contains("runs uncontained in Bobby's session; signed alone") && review(&undeclared).as_str().contains("boundary is none"), "the review says which before it is signed");
        let v = serde_json::json!({"id": "abababababab", "as":"bobby", "to": b.asker, "text": approval::batch_text(&b), "signed": {"at": clock::iso(clock::now_secs()), "verifier": "external-signer"}, "delivery": {"outcome":"written"}, "closed": null});
        fs::write(w.chitin.join("abababababab.json"), v.to_string()).unwrap();
        if crate::sandbox::available() {
            // one signature, but the sitting's order still holds and a refused start uses nothing up
            assert!(run_job(&w.j, &second.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string().contains("waits for earlier step"));
            assert!(!w.j.used(&format!("abababababab_{}", second.id)));
            let mut lines = vec![];
            for j in [&first, &second] {
                let r = run_job(&w.j, &j.id, &w.ctx, &mut |_, l| lines.push(l.to_string())).unwrap();
                assert!(r.run.succeeded() && r.run.approval.as_deref() == Some("abababababab"), "{}", r.run.summary);
            }
            assert_eq!(lines, vec!["first", "second"]);
            let snap = Snapshot::from_events(&w.j.load().unwrap());
            assert_eq!(snap.sitting_state(&s.id), State::Done);
            assert!(w.j.used(&format!("abababababab_{}", first.id)) && w.j.used(&format!("abababababab_{}", second.id)));
            // a job already done is not signed again
            assert!(queue_batch(&w.j, &[first.id.clone()]).unwrap_err().to_string().contains("is done"));
        } else {
            // no sandbox here: the batched jobs are refused, never run uncontained, and nothing is used up
            let e = run_job(&w.j, &first.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
            assert!(e.contains("boundary sandbox needs"), "{e}");
            assert!(!w.j.used(&format!("abababababab_{}", first.id)));
        }
        // the widenings were named, not signed: each waits for its own signature
        for (j, id) in [(&wide, "cdcdcdcdcdcd"), (&undeclared, "efefefefefef")] {
            let e = run_job(&w.j, &j.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
            assert!(e.starts_with("NOT-APPROVED"), "{e}");
            sign(&w, j, id);
            assert!(run_job(&w.j, &j.id, &w.ctx, &mut |_, _| {}).unwrap().run.succeeded());
        }
    }

    #[test]
    fn queue_refuses_what_validation_refuses_and_stores_nothing_runnable() {
        let w = world();
        let mut s = spec(&w, "x", "echo");
        s.undo = None;
        assert!(queue(&w.j, s).unwrap_err().to_string().contains("undo"));
        let mut s = spec(&w, "x", "echo");
        s.kind = "nonsense".into();
        s.boundary = None;
        assert!(queue(&w.j, s).is_err());
        let mut s = spec(&w, "x", "echo");
        s.asker = "seat a (x)".into();
        assert!(queue(&w.j, s).is_err(), "an asker is a seat name, not free text");
        let mut s = spec(&w, "as bobby", "echo x");
        s.asker = "bobby".into();
        assert!(queue(&w.j, s).unwrap_err().to_string().contains("bobby is the signer"), "no job is queued with bobby as its asker");
        assert!(Snapshot::from_events(&w.j.load().unwrap()).jobs.is_empty());
    }

    /// End to end through `gate`/`run_job`, not just the approval unit tests: a class's named seat may sign
    /// its own job (recorded as `class:<name>/<signer>`), and the very same seat's key is refused
    /// `NOT-THE-PERSON` on a job no class covers (a bobby-class job by default).
    #[test]
    fn a_seats_class_lets_its_seat_approve_its_own_job_and_refuses_the_same_seat_on_a_bobby_class_job() {
        let mut w = world();
        let dir = w._t.path().join("fleet-decisions");
        fs::create_dir_all(&dir).unwrap();
        let script_path = dir.join("land-x.sh");
        fs::write(&script_path, "#!/bin/sh\necho landed\n").unwrap();

        let mut s = spec(&w, "land it", "echo landed");
        s.name = "land/x".into();
        let covered = queue(&w.j, s).unwrap();
        w.j.append(&Event::ScriptImported {
            at: clock::now_iso(),
            import: crate::model::ScriptImport { job: covered.id.clone(), from: script_path.to_str().unwrap().into(), script_sha256: covered.script_sha256.clone().unwrap() },
        })
        .unwrap();

        let outside = queue(&w.j, spec(&w, "unrelated", "echo hi")).unwrap();

        let now = clock::now_secs();
        let policy = format!(
            r#"{{"classes":[{{"name":"land","job_names":["land/*"],"source_dir":{:?},"approver":{{"seats":["work-desktop"]}},"allow":["uncontained"],"max_timeout_secs":1800,"expires":{:?}}}]}}"#,
            dir.to_str().unwrap(),
            clock::iso(now + 7 * 86_400),
        );
        w.ctx.policy = Some(crate::policy::Policy::parse(policy.as_bytes(), now).unwrap());

        // `praxis run --apply` counts no class seats today: its foreground ticket counts none (Codex on 1b7c899,
        // ops.rs:361; the fix is its own PR). So show says the seat's sign does not hold for that start, and the start's
        // check and its ticket both refuse it, using nothing up.
        sign_as(&w, &covered, "aabbccddeeff", "work-desktop");
        let shown = sign_state(&w.j, &Snapshot::from_events(&w.j.load().unwrap()), &covered, &w.ctx).unwrap();
        assert_eq!(shown.as_str(), "does-not-hold", "{}", shown.line(&covered.id));
        assert!(shown.line(&covered.id).contains("NOT-THE-PERSON"), "{}", shown.line(&covered.id));
        let refused = check_start(&w.j, &covered.id, &w.ctx).unwrap_err().to_string();
        assert!(refused.starts_with("NOT-THE-PERSON"), "{refused}");
        let refused = detached_start_ticket(&w.j, &covered, &BTreeMap::new(), "a1b2c3d4e5f6", &w.ctx).unwrap_err().to_string();
        assert!(refused.starts_with("NOT-THE-PERSON"), "{refused}");
        assert!(!w.j.used("aabbccddeeff"));

        // A covered job its class's seat signs for the serve pass: show says signed, not started, and names the pass; the
        // pass starts it; the run is recorded under the class, and its use fact names the sign.
        fn covered_job(w: &World, name: &str, from: &std::path::Path) -> Job {
            let mut s = spec(w, "land it from the phone", "echo landed");
            s.name = name.into();
            s.start_on_sign = Some("test-node".into());
            let job = queue(&w.j, s).unwrap();
            w.j.append(&Event::ScriptImported { at: clock::now_iso(), import: crate::model::ScriptImport { job: job.id.clone(), from: from.to_str().unwrap().into(), script_sha256: job.script_sha256.clone().unwrap() } }).unwrap();
            job
        }
        let phone = covered_job(&w, "land/y", &script_path);
        sign_as(&w, &phone, "bbccddeeff00", "work-desktop");
        let shown = sign_state(&w.j, &Snapshot::from_events(&w.j.load().unwrap()), &phone, &w.ctx).unwrap();
        assert_eq!(shown.as_str(), "signed-not-started", "{}", shown.line(&phone.id));
        assert!(shown.line(&phone.id).contains("serve-starts pass on test-node"), "{}", shown.line(&phone.id));
        let bobby = w.ctx.starter.clone();
        w.ctx.starter = Starter { uid: approval::own_uid(), terminal: None, serve: Some("test-node".into()) };
        let look = serve_starts(&w.j, &w.ctx, &mut |_, _| {}).unwrap();
        assert_eq!(look.started.len(), 1, "{:?}", look.left);
        let r = look.started[0].1.as_ref().unwrap();
        assert!(r.run.succeeded(), "{}", r.run.summary);
        assert_eq!(r.run.approval.as_deref(), Some("class:land/work-desktop"));
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert_eq!(snap.consumed.last().map(|u| (u.approval.as_str(), u.intent.as_deref())), Some(("class:land/work-desktop", Some("bbccddeeff00"))));
        assert_eq!(sign_state(&w.j, &snap, &phone, &w.ctx).unwrap().as_str(), "used");

        // The Consolidator's direction on 1b7c899: an old class use fact names no sign, so a sign of that seat in its
        // window may be the one it used. Show and the real start give the same answer from the same plan: show says it
        // does not hold (USE-UNKNOWN), and the serve pass refuses it with the same words, using nothing up.
        let old = covered_job(&w, "land/z", &script_path);
        w.j.append(&Event::ApprovalConsumed { at: clock::now_iso(), approval: "class:land/work-desktop".into(), job: old.id.clone(), intent: None }).unwrap();
        sign_as(&w, &old, "ccddeeff0011", "work-desktop");
        let shown = sign_state(&w.j, &Snapshot::from_events(&w.j.load().unwrap()), &old, &w.ctx).unwrap();
        assert_eq!(shown.as_str(), "does-not-hold", "{}", shown.line(&old.id));
        assert!(shown.line(&old.id).contains("USE-UNKNOWN"), "{}", shown.line(&old.id));
        let look = serve_starts(&w.j, &w.ctx, &mut |_, _| {}).unwrap();
        assert!(look.started.is_empty(), "{:?}", look.started.iter().map(|s| &s.0).collect::<Vec<_>>());
        assert!(look.left.iter().any(|(id, why)| *id == old.id && why.starts_with("USE-UNKNOWN")), "{:?}", look.left);
        assert!(!w.j.used("ccddeeff0011"));
        w.ctx.starter = bobby;

        // The same seat's key, on a job no class covers, is refused: naming a seat in one class never
        // widens who may sign for an unrelated, bobby-class job.
        sign_as(&w, &outside, "bbccddeeffaa", "work-desktop");
        let err = run_job(&w.j, &outside.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
        assert!(err.starts_with("NOT-THE-PERSON"), "{err}");
        let snap = Snapshot::from_events(&w.j.load().unwrap());
        assert!(snap.q_job_runs(&outside.id, crate::fold::Page::first())[0].summary.starts_with("refused: NOT-THE-PERSON"));
    }

    /// Codex on 66c9557 (approval.rs:448, 677–708; ops.rs:897–900, 996–1009): show says a sign was used only with a
    /// recorded start Activity. A take with no recorded start (a consume followed by a failed journal append) says so;
    /// USE-UNKNOWN says the record cannot tell, never that a run used it; a sign only dry runs ran on says an apply has
    /// not started.
    #[test]
    fn show_says_used_only_with_a_recorded_start() {
        let state = |w: &World, job: &Job| sign_state(&w.j, &Snapshot::from_events(&w.j.load().unwrap()), job, &w.ctx).unwrap();
        // Taken, and no start recorded after it: the ledger and the use fact as run_job writes them, then nothing.
        let w = world();
        let job = queue(&w.j, spec(&w, "taken", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let i = approval::find_intents(&w.chitin, &job.id).unwrap().remove(0);
        assert!(w.j.consume(&i.use_key(&job.id)).unwrap());
        let at = clock::now_iso();
        w.j.append(&Event::ApprovalConsumed { at: at.clone(), approval: i.id.clone(), job: job.id.clone(), intent: Some(i.id.clone()) }).unwrap();
        let s = state(&w, &job);
        assert_eq!(s.as_str(), "taken", "{}", s.line(&job.id));
        assert!(s.line(&job.id).contains(&format!("taken for a start at {at}; no start is recorded on this machine")) && !s.line(&job.id).contains("used"), "{}", s.line(&job.id));
        // The ledger alone (no use fact): still taken, never "used".
        let w = world();
        let job = queue(&w.j, spec(&w, "ledger only", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let i = approval::find_intents(&w.chitin, &job.id).unwrap().remove(0);
        assert!(w.j.consume(&i.use_key(&job.id)).unwrap());
        let s = state(&w, &job);
        assert_eq!(s.as_str(), "taken", "{}", s.line(&job.id));
        assert!(s.line(&job.id).contains("no start is recorded on this machine"), "{}", s.line(&job.id));
        // Taken on another node, as its records sync here: the use fact and the running state, but no start. The word
        // claims no start and no missing start.
        let w = world();
        let mut elsewhere = spec(&w, "on another node", "echo hi");
        elsewhere.runs_on = Some("orthrus".into());
        let job = queue(&w.j, elsewhere).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let class = "class:land/work-desktop";
        w.j.append(&Event::ApprovalConsumed { at: clock::now_iso(), approval: class.into(), job: job.id.clone(), intent: Some("aabbccddeeff".into()) }).unwrap();
        set(&w.j, &job.id, State::Running, "praxis", "run started").unwrap();
        let s = state(&w, &job);
        assert_eq!(s.as_str(), "taken", "{}", s.line(&job.id));
        assert!(s.line(&job.id).contains("no start is recorded on this machine"), "{}", s.line(&job.id));
        // Its run ended and synced, still without a start fact. A run on another record is not this sign's start; the run
        // that carries the use fact's own class record is.
        let ended = |id: &str, approval: &str| Run { id: id.into(), job: job.id.clone(), name: String::new(), started_at: clock::now_iso(), ended_at: clock::now_iso(), exit: Some(0), signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: String::new(), output_digest: String::new(), output_bytes: 0, approval: Some(approval.into()), summary: String::new(), dry: false, started_by: None };
        w.j.append(&Event::RunRecorded { at: clock::now_iso(), run: ended("e0e0e0e0e0e0", "class:land/other-seat") }).unwrap();
        assert_eq!(state(&w, &job).as_str(), "taken", "{}", state(&w, &job).line(&job.id));
        w.j.append(&Event::RunRecorded { at: clock::now_iso(), run: ended("e1e1e1e1e1e1", class) }).unwrap();
        let s = state(&w, &job);
        assert_eq!(s.as_str(), "used", "{}", s.line(&job.id));
        assert!(s.line(&job.id).contains("used: run e1e1e1e1e1e1 started on it at"), "{}", s.line(&job.id));
        // A real apply: the run is the start Activity, named with its id.
        let w = world();
        let job = queue(&w.j, spec(&w, "applied", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let r = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap();
        let s = state(&w, &job);
        assert_eq!(s.as_str(), "used");
        assert!(s.line(&job.id).contains(&format!("used: run {} started on it at", r.run.id)), "{}", s.line(&job.id));
        // USE-UNKNOWN: the record cannot tell; it never says a run used this sign.
        let e = Refusal::UseUnknown.to_string();
        assert!(e.starts_with("USE-UNKNOWN: the record cannot tell whether this sign was used") && !e.contains("a run of this job used"), "{e}");
        // Dry runs only: the sign reads that an apply has not started.
        let w = world();
        let job = queue(&w.j, spec(&w, "dry only", "echo hi")).unwrap();
        sign(&w, &job, "aabbccddeeff");
        let dry = Run { id: "d1d1d1d1d1d1".into(), job: job.id.clone(), name: String::new(), started_at: clock::now_iso(), ended_at: clock::now_iso(), exit: Some(0), signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: String::new(), output_digest: String::new(), output_bytes: 0, approval: Some("aabbccddeeff".into()), summary: String::new(), dry: true, started_by: None };
        w.j.append(&Event::RunRecorded { at: clock::now_iso(), run: dry }).unwrap();
        let s = state(&w, &job);
        assert_eq!(s.as_str(), "signed-not-started", "{}", s.line(&job.id));
        assert!(s.line(&job.id).contains("dry runs only (1); an apply has not started") && !s.line(&job.id).contains("), not started"), "{}", s.line(&job.id));
    }

    /// Codex on 66c9557 (ops.rs:774–807, 877–882, 1113–1118): show read the sign plan without the job-state checks of
    /// the run and resume gate. Both ask `job_startable` now: a retired, done, running or withdrawn job with a valid,
    /// unused sign names no start in show, and the real start refuses with the same reason.
    #[test]
    fn show_names_no_start_for_a_job_whose_state_the_gate_refuses() {
        for st in [State::Retired, State::Done, State::Running] {
            let w = world();
            let job = queue(&w.j, spec(&w, "stateful", "echo hi")).unwrap();
            sign(&w, &job, "aabbccddeeff");
            assert_eq!(sign_state(&w.j, &Snapshot::from_events(&w.j.load().unwrap()), &job, &w.ctx).unwrap().as_str(), "signed-not-started");
            set(&w.j, &job.id, st, "bobby", "test").unwrap();
            let snap = Snapshot::from_events(&w.j.load().unwrap());
            let s = sign_state(&w.j, &snap, &job, &w.ctx).unwrap();
            let line = s.line(&job.id);
            assert_eq!(s.as_str(), "does-not-hold", "{st:?}: {line}");
            assert!(line.contains("STATE: ") && !line.contains("praxis run") && !line.contains("What starts it"), "{st:?}: {line}");
            let why = job_startable(&w.j, &snap, &job.id).unwrap_err().to_string();
            assert!(line.contains(Shown::new(&why).as_str()), "{st:?}: show gives the gate's reason: {line} / {why}");
            let e = run_job(&w.j, &job.id, &w.ctx, &mut |_, _| {}).unwrap_err().to_string();
            assert!(e.contains(&why), "{st:?}: the real start refuses with the same reason: {e}");
            assert!(!w.j.used(&approval::find_intents(&w.chitin, &job.id).unwrap()[0].use_key(&job.id)), "{st:?}: nothing used up");
        }
    }
}
