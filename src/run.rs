//! Spawn a job and record what happened. Backends: `session`/`none` (local), `sandbox` (sandbox-exec;
//! refused where it cannot run, never quietly run looser), `vm` and `remote` (the launcher `remote::plan` builds).
use crate::clock;
use crate::digest::sha256_hex;
use crate::env::{build_env, env_digest};
use crate::model::{Boundary, Job, Run};
use crate::report::{self, Accumulator, ExecutionReport, Timing};
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_INTERPRETER: &str = "/bin/bash";
/// The variable that names the praxis binary inside a local job.
pub const BIN_ENV: &str = "PRAXIS_BIN";

/// One line of a job's output is kept up to this many bytes; the rest of that line is dropped.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// The log of one run is never bigger than this (it is held in memory, stored as a blob and synced between nodes).
/// Past it the job keeps running and its lines are still counted and streamed. The log keeps its head and its last
/// `TAIL_BYTES`, so a loud job that then fails still has its final error on record; the middle is left out.
pub const MAX_LOG_BYTES: usize = 8 * 1024 * 1024;
/// The part of `MAX_LOG_BYTES` kept for the last lines once the log is full.
pub const TAIL_BYTES: usize = 256 * 1024;
/// The part of `MAX_LOG_BYTES` kept for the note between the head and the tail.
const NOTE_BYTES: usize = 256;
/// A run silent for longer than this, when its last line announced no wait, has the silence named in its summary
/// (must-do 15: no silent waits). A line announces a wait with "next look in N s" (the shape `praxis wait` and
/// a rate-limited GitHub call log); then the silence may last N s and `LOOK_GRACE_S` for the look itself.
pub const QUIET_LIMIT_S: f64 = 60.0;
pub const LOOK_GRACE_S: f64 = 30.0;

/// The longest silence in a run that no wait announced. Times are seconds since the run started.
#[derive(Default)]
struct Quiet {
    last_s: f64,
    allowed_s: f64,
    longest_s: f64,
}

impl Quiet {
    fn gap(&mut self, at_s: f64) {
        let g = at_s - self.last_s;
        if g > QUIET_LIMIT_S.max(self.allowed_s) {
            self.longest_s = self.longest_s.max(g);
        }
        self.last_s = at_s;
    }
    /// A line of output at `at_s`: the silence before it is measured, and the wait it announces, if any, allowed.
    fn line(&mut self, at_s: f64, text: &str) {
        self.gap(at_s);
        self.allowed_s = announced_wait_s(text).map_or(0.0, |s| s + LOOK_GRACE_S);
    }
    /// The job ended at `at_s`: the silence after its last line counts too.
    fn end(&mut self, at_s: f64) {
        self.gap(at_s);
    }
    /// What the summary says about it: nothing, or "; silent for N s without saying why".
    fn note(&self) -> String {
        if self.longest_s > 0.0 {
            format!("; silent for {:.0} s without saying why", self.longest_s)
        } else {
            String::new()
        }
    }
}

/// The seconds a line says the job will wait: "next look in N s".
fn announced_wait_s(text: &str) -> Option<f64> {
    const SAYS: &str = "next look in ";
    let rest = &text[text.find(SAYS)? + SAYS.len()..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || !rest[digits..].starts_with(" s") {
        return None;
    }
    rest[..digits].parse().ok()
}

pub struct RunRequest<'a> {
    pub job: &'a Job,
    pub script: &'a [u8],
    pub caller_env: &'a BTreeMap<String, String>,
    pub inputs: &'a BTreeMap<String, String>,
    pub work_dir: &'a Path,
    pub interpreter: &'a str,
    pub approval: Option<String>,
    /// A dry run: the job gets `PRAXIS_MODE=dry` instead of `apply`, and the Run says so.
    pub dry: bool,
    /// The run's id when a start already gave one out (`praxis run` prints it before the run begins); else new.
    pub run_id: Option<String>,
    /// Resolved secrets, item name -> value, for exactly the items the manifest names (see `secrets`).
    pub secrets: &'a BTreeMap<String, String>,
}

pub struct Outcome {
    pub run: Run,
    /// Timing and resource facts for this run; `node` and `placement_reason` are filled in by the caller.
    pub report: ExecutionReport,
    /// NDJSON: one {"stream":"out"|"err","line":"..."} per line. Its sha256 is the Run's output_digest.
    pub log: Vec<u8>,
}

/// Checks everything that can be checked before anything runs. Err means nothing was started.
pub fn preflight(req: &RunRequest) -> Result<()> {
    let job = req.job;
    job.validate().map_err(|e| anyhow!("job {} no longer validates: {e}", job.id))?;
    let want = job.script_sha256.as_deref().ok_or_else(|| anyhow!("job {} is a hands step: it has no script to run", job.id))?;
    let got = sha256_hex(req.script);
    if got != want {
        bail!("script hash changed since review: reviewed {want}, have {got}");
    }
    match job.manifest.boundary {
        Boundary::Session | Boundary::None | Boundary::Vm | Boundary::Remote => {}
        Boundary::Sandbox => {
            if !crate::sandbox::available() {
                bail!("boundary sandbox needs {} and it cannot run here; refusing rather than run job {} uncontained", crate::sandbox::SANDBOX_EXEC, job.id);
            }
        }
    }
    for item in &job.manifest.secrets {
        if !req.secrets.contains_key(item) {
            bail!("secret item {item} was not resolved for job {}", job.id);
        }
    }
    if let Some(extra) = req.secrets.keys().find(|k| !job.manifest.secrets.contains(k)) {
        bail!("secret item {extra} is not named by job {}; refusing to pass it", job.id);
    }
    if job.manifest.agent && crate::env::agent_socket(&job.manifest, req.caller_env).is_none() {
        bail!("job {} is signed to use Bobby's ssh agent and there is no agent socket here (SSH_AUTH_SOCK unset, or not a socket); nothing was started", job.id);
    }
    for spec in &job.manifest.inputs {
        let v = req.inputs.get(&spec.name).ok_or_else(|| anyhow!("input {} is required", spec.name))?;
        spec.check(v).map_err(|e| anyhow!(e))?;
    }
    if let Some(extra) = req.inputs.keys().find(|k| !job.manifest.inputs.iter().any(|s| &s.name == *k)) {
        bail!("input {extra} is not declared by this job");
    }
    Ok(())
}

/// Seconds between the job being queued and now, when its created_at parses.
fn queue_wait_s(job: &Job) -> Option<f64> {
    clock::parse_iso(&job.created_at).map(|c| clock::now_secs().saturating_sub(c) as f64)
}

// Plain libc calls, declared here rather than pulling in a crate. Both take and return plain integers.
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn setpriority(which: i32, who: u32, prio: i32) -> i32;
    fn getpriority(which: i32, who: u32) -> i32;
}

/// Runs in the forked child before exec: the job and all it starts run at niceness `n` (praxis itself is not touched).
/// Raising niceness needs no privilege; a child already nicer than `n` is left as it is. Any other failure fails the
/// spawn, so a job never runs quietly at full priority on a node that limits it.
fn lower_priority(n: i32) -> std::io::Result<()> {
    const PRIO_PROCESS: i32 = 0; // the same on Linux and macOS
    // SAFETY: get/setpriority(2) on this process take plain integers; both are single system calls, fine after fork.
    unsafe {
        if setpriority(PRIO_PROCESS, 0, n) == 0 || getpriority(PRIO_PROCESS, 0) >= n {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

/// SIGKILL to the job's whole process group (the child leads it; see `process_group(0)` in `execute`).
fn kill_group(pid: u32) {
    const SIGKILL: i32 = 9;
    signal_group(pid, SIGKILL);
}

/// A signal to the job's whole process group.
fn signal_group(pid: u32, sig: i32) {
    // SAFETY: kill(2) takes plain integers and touches no memory of ours.
    unsafe {
        kill(-(pid as i32), sig);
    }
}

/// How long a seat waits after it exits before praxis starts it again.
pub const SEAT_BACKOFF: Duration = Duration::from_secs(30);
/// How long a seat has to end after SIGTERM before its group is killed. Under the 10 s `praxis stop` waits.
const SEAT_STOP_GRACE: Duration = Duration::from_secs(5);
/// How many earlier starts a seat's last log names.
const SEAT_HISTORY: usize = 20;

/// Whether a process with this pid exists and we may signal it: kill(pid, 0), what `kill -0` asks in job-name.sh.
pub fn alive(pid: u32) -> bool {
    // pid 0 or a negative pid would ask about a process group, not one process.
    // SAFETY: kill(2) with signal 0 sends nothing; it takes plain integers and touches no memory of ours.
    pid > 0 && pid <= i32::MAX as u32 && unsafe { kill(pid as i32, 0) } == 0
}

/// The signals that ask praxis to stop. The numbers are the same on Linux and macOS.
const STOP_SIGNALS: [(i32, &str); 3] = [(1, "SIGHUP"), (2, "SIGINT"), (15, "SIGTERM")];
const SIG_IGN: usize = 1;
const SIG_ERR: usize = usize::MAX;
/// The stop signal praxis got while a job ran, or 0. Set by `on_stop_signal`, read by the wait loop.
static STOP: AtomicI32 = AtomicI32::new(0);
/// How many runs in this process are watching for stop signals, and the handlers there before the first one.
static WATCHERS: Mutex<(usize, [usize; 3])> = Mutex::new((0, [0; 3]));

/// Only stores the number: an atomic store is all a signal handler may safely do here.
extern "C" fn on_stop_signal(sig: i32) {
    STOP.store(sig, Ordering::SeqCst);
}

/// While a job runs, SIGINT, SIGTERM and SIGHUP are caught instead of killing praxis, so praxis can kill the job's
/// group and record the run. The job is in its own group, so without this it would outlive praxis at a terminal.
/// A signal that was ignored before (`nohup`) stays ignored. Dropping the watch kills the job's group if it was
/// never reaped (praxis is failing or panicking) and puts the previous handlers back.
struct Watch {
    child: Option<u32>,
    released: bool,
}

impl Watch {
    fn start() -> Watch {
        let mut w = WATCHERS.lock().unwrap_or_else(|e| e.into_inner());
        if w.0 == 0 {
            STOP.store(0, Ordering::SeqCst);
            for (i, (sig, _)) in STOP_SIGNALS.iter().enumerate() {
                // SAFETY: signal(2) with a handler that only does an atomic store.
                let prev = unsafe { signal(*sig, on_stop_signal as extern "C" fn(i32) as usize) };
                if prev == SIG_IGN {
                    unsafe { signal(*sig, SIG_IGN) };
                }
                w.1[i] = prev;
            }
        }
        w.0 += 1;
        Watch { child: None, released: false }
    }

    /// The stop signal praxis got since the watch started, if any.
    fn stop_signal(&self) -> Option<i32> {
        match STOP.load(Ordering::SeqCst) {
            0 => None,
            s => Some(s),
        }
    }

    /// The child was reaped: nothing is left to kill, and praxis goes back to its previous handlers.
    fn reaped(&mut self) {
        self.child = None;
        self.release();
    }

    fn release(&mut self) {
        if std::mem::replace(&mut self.released, true) {
            return;
        }
        let mut w = WATCHERS.lock().unwrap_or_else(|e| e.into_inner());
        w.0 -= 1;
        if w.0 == 0 {
            for (i, (sig, _)) in STOP_SIGNALS.iter().enumerate() {
                if w.1[i] != SIG_ERR {
                    // SAFETY: puts back the handler signal(2) returned.
                    unsafe { signal(*sig, w.1[i]) };
                }
            }
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        if let Some(pid) = self.child.take() {
            kill_group(pid);
        }
        self.release();
    }
}

fn signal_name(sig: i32) -> String {
    STOP_SIGNALS.iter().find(|(s, _)| *s == sig).map_or_else(|| format!("signal {sig}"), |(_, n)| n.to_string())
}

/// One output line as text with secret values scrubbed out.
fn clean(bytes: &[u8], secrets: &BTreeMap<String, String>) -> String {
    crate::secrets::scrub(String::from_utf8_lossy(bytes).trim_end_matches(['\n', '\r']), secrets)
}

/// Reads one line, through its newline, keeping at most `cap` bytes of it. The bool says the line was longer.
/// None at the end of the input (or when it cannot be read any more).
fn read_line_capped(r: &mut impl BufRead, cap: usize) -> Option<(Vec<u8>, bool)> {
    let (mut line, mut cut, mut any) = (vec![], false, false);
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return any.then_some((line, cut)),
        };
        if buf.is_empty() {
            return any.then_some((line, cut));
        }
        any = true;
        let (text, used, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (&buf[..i], i + 1, true),
            None => (buf, buf.len(), false),
        };
        let room = cap - line.len();
        cut |= text.len() > room;
        line.extend_from_slice(&text[..text.len().min(room)]);
        r.consume(used);
        if done {
            return Some((line, cut));
        }
    }
}

/// One NDJSON log line, through the one JSON writer (`out::json_bytes`): a hidden character in the job's output is a
/// `\uXXXX` escape in the log's bytes (a `tail` of the log on a terminal cannot be reordered by it) and the same character
/// once parsed, so `praxis log` and `follow` read back exactly what the job wrote.
fn log_line(stream: &str, text: &str) -> Vec<u8> {
    let mut l = crate::out::json_bytes(&serde_json::json!({ "stream": stream, "line": text })).expect("json");
    l.push(b'\n');
    l
}

pub fn execute(req: &RunRequest, on_line: &mut dyn FnMut(&str, &str)) -> Result<Outcome> {
    execute_with(req, &crate::place::Limits::NONE, on_line)
}

/// `execute` under a node's limits (see `place`): the `-j` variables go into the job's environment, over the manifest's,
/// and the process praxis spawns runs at the node's niceness. For `vm` and `remote` that process is the launcher (limactl
/// or ssh): the variables reach the job, the niceness does not reach a VM's own CPUs or another machine.
pub fn execute_with(req: &RunRequest, limits: &crate::place::Limits, on_line: &mut dyn FnMut(&str, &str)) -> Result<Outcome> {
    preflight(req)?;
    let job = req.job;
    let m = &job.manifest;
    let mut env = build_env(m, req.caller_env, req.inputs);
    env.extend(limits.env());
    // Every job is told which run this is. A manifest cannot set it: vars starting PRAXIS_ are refused.
    let mode = if req.dry { "dry" } else { "apply" };
    env.insert("PRAXIS_MODE".to_string(), mode.to_string());
    let sandboxed = m.boundary == Boundary::Sandbox;
    let remote = matches!(m.boundary, Boundary::Vm | Boundary::Remote);
    // A sandboxed job gets its own tmp dir (the only writable place besides its declared mounts).
    let tmp_dir = req.work_dir.join(format!("tmp-{}-{}", job.id, std::process::id()));
    if sandboxed {
        std::fs::create_dir_all(&tmp_dir)?;
        env.insert("TMPDIR".into(), tmp_dir.to_string_lossy().to_string());
    }
    // The digest is taken before secrets go in, so a Run never records them.
    let digest = env_digest(&env);
    // Local children get secrets as env vars. Remote ones get them on stdin (remote.rs): a launcher's
    // environment and argv are visible, its stdin is not.
    if !remote {
        for (item, value) in req.secrets {
            env.insert(crate::secrets::env_name(item), value.clone());
        }
        // The praxis running the job, for its in-job verbs (`"$PRAXIS_BIN" gh -- ...`, see injob) whatever the
        // job's PATH. Like a secret, it is added after the digest: it names this binary, not the job's environment.
        if let Ok(exe) = std::env::current_exe().and_then(std::fs::canonicalize) {
            env.insert(BIN_ENV.into(), exe.to_string_lossy().to_string());
        }
    }
    let started_at = clock::now_iso();
    let started = Instant::now();
    let rid = req.run_id.clone().unwrap_or_else(|| sha256_hex(format!("{}|{}|{}", job.id, started_at, std::process::id()).as_bytes())[..12].to_string());

    let script_path = req.work_dir.join(format!("praxis-{}-{}.sh", job.id, std::process::id()));
    if !remote {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o700).open(&script_path)?;
        f.write_all(req.script)?;
    }
    let cwd = if sandboxed { req.work_dir } else { env.get("HOME").filter(|h| Path::new(h).is_dir()).map(Path::new).unwrap_or(req.work_dir) };
    let mut log: Vec<u8> = vec![];
    let mut lines = 0u64;

    let profile_path = req.work_dir.join(format!("praxis-{}-{}.sb", job.id, std::process::id()));
    let built: std::io::Result<(Command, Option<Vec<u8>>)> = if remote {
        crate::remote::plan(m.boundary, m.target.as_deref().unwrap_or(""), req.interpreter, &env, req.secrets, req.script, req.caller_env, &crate::chitin::resolve_tool)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::NotFound, e.to_string()))
            .map(|l| {
                let mut c = Command::new(&l.program);
                c.args(&l.args).env_clear().envs(&l.env);
                (c, Some(l.stdin))
            })
    } else if sandboxed {
        // The sandbox matches real paths, so every path in the profile is canonicalized first.
        let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let home = canon(Path::new(env.get("HOME").map_or("/var/empty", String::as_str)));
        let mut sm = m.clone();
        for mt in &mut sm.mounts {
            mt.path = canon(Path::new(&mt.path)).to_string_lossy().to_string();
        }
        std::fs::write(&profile_path, crate::sandbox::profile(&sm, &home.to_string_lossy(), &canon(req.work_dir)))?;
        let mut c = Command::new(crate::sandbox::SANDBOX_EXEC);
        c.arg("-f").arg(&profile_path).arg(req.interpreter).arg(&script_path).args(&m.args).env_clear().envs(&env);
        Ok((c, None))
    } else {
        let mut c = Command::new(req.interpreter);
        c.arg(&script_path).args(&m.args).env_clear().envs(&env);
        Ok((c, None))
    };
    // Watching starts before the spawn, so a Ctrl-C in between is not lost; the job gets default handlers back at exec.
    let mut watch = Watch::start();
    let nice = limits.nice;
    let spawned = built.and_then(|(mut cmd, payload)| {
        if let Some(n) = nice {
            // SAFETY: the closure only makes the system calls in `lower_priority`; it allocates nothing.
            unsafe {
                cmd.pre_exec(move || lower_priority(n));
            }
        }
        // Its own process group, so a timeout can kill everything the job started, not just its shell.
        cmd.process_group(0).current_dir(cwd).stdin(if payload.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        if let (Some(p), Some(mut si)) = (payload, child.stdin.take()) {
            // Written from its own thread so a big script cannot block on a full pipe; closing it ends `bash -s`.
            std::thread::spawn(move || {
                use std::io::Write;
                si.write_all(&p).ok();
            });
        }
        Ok(child)
    });
    let cleanup = || {
        std::fs::remove_file(&script_path).ok();
        std::fs::remove_file(&profile_path).ok();
        if sandboxed {
            std::fs::remove_dir_all(&tmp_dir).ok();
        }
    };
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            cleanup();
            let spawn_fail_report = report::build_report(&rid, &Timing { wall_s: started.elapsed().as_secs_f64(), queue_wait_s: queue_wait_s(job), ..Default::default() }, None, None);
            let what = if remote { "the launcher (limactl or ssh)" } else { req.interpreter };
            let summary = format!("could not start {what} for job {}: {e} (PATH was {})", job.id, env.get("PATH").map_or("", String::as_str));
            return Ok(Outcome { run: Run { id: rid, job: job.id.clone(), name: job.name.clone(), started_at, ended_at: clock::now_iso(), exit: None, signal: None, spawn_error: Some(e.to_string()), boundary_used: m.boundary, env_digest: digest, output_digest: sha256_hex(&log), output_bytes: 0, approval: req.approval.clone(), summary, dry: req.dry, started_by: None }, log, report: spawn_fail_report });
        }
    };
    watch.child = Some(child.id());

    // Bounded: when praxis falls behind, the readers wait, the pipe fills and the job waits. Nothing piles up here.
    let (tx, rx) = mpsc::sync_channel::<(&'static str, Vec<u8>, bool)>(256);
    let mut readers = vec![];
    for (name, pipe) in [("out", child.stdout.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>)), ("err", child.stderr.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>))] {
        if let Some(p) = pipe {
            let tx = tx.clone();
            readers.push(std::thread::spawn(move || {
                let mut r = BufReader::new(p);
                while let Some((line, cut)) = read_line_capped(&mut r, MAX_LINE_BYTES) {
                    if tx.send((name, line, cut)).is_err() {
                        break;
                    }
                }
            }));
        }
    }
    drop(tx);

    // A seat (timeout_secs 0) has no deadline, and a stop asks it to end (SIGTERM) before its group is killed.
    let deadline = (m.timeout_secs > 0).then(|| Duration::from_secs(m.timeout_secs));
    let seat = job.kind == crate::model::SEAT_KIND;
    let mut termed_at: Option<Instant> = None;
    let mut timed_out = false;
    let mut interrupted: Option<i32> = None;
    let mut status = None;
    let mut exited_at: Option<Instant> = None;
    // Report facts. Resources are sampled only for local runs: a launcher's `ps` would measure ssh, not the job.
    let mut acc = if remote { None } else { Some(Accumulator::default()) };
    if let Some(a) = acc.as_mut() {
        a.system(report::system_sample());
    }
    let mut last_proc = started.checked_sub(Duration::from_secs(1)).unwrap_or(started);
    let mut last_sys = Instant::now();
    let (mut first_out, mut last_event, mut max_gap) = (None::<Instant>, started, 0.0f64);
    let mut quiet = Quiet::default();
    let mut log_full = false;
    // Once the log is full: the latest entries (at most TAIL_BYTES of them) and how many older ones were let go.
    let (mut tail, mut tail_bytes, mut left_out) = (std::collections::VecDeque::<Vec<u8>>::new(), 0usize, 0u64);
    let longest_secret = req.secrets.values().map(String::len).max().unwrap_or(0);
    let mut take = |stream: &'static str, bytes: Vec<u8>, cut: bool| {
        lines += 1;
        let now = Instant::now();
        max_gap = max_gap.max(now.duration_since(last_event).as_secs_f64());
        last_event = now;
        first_out.get_or_insert(now);
        let mut text = clean(&bytes, req.secrets);
        if cut {
            // The cut may fall inside a secret, and part of a secret is not scrubbed: drop a secret's length from the end.
            let keep = text.chars().count().saturating_sub(longest_secret);
            text = text.chars().take(keep).collect();
            text.push_str(&format!(" [praxis: line cut at {MAX_LINE_BYTES} bytes]"));
        }
        quiet.line(now.duration_since(started).as_secs_f64(), &text);
        on_line(stream, &text);
        let entry = log_line(stream, &text);
        if !log_full && log.len() + entry.len() <= MAX_LOG_BYTES - TAIL_BYTES - NOTE_BYTES {
            log.extend(entry);
            return;
        }
        log_full = true;
        tail_bytes += entry.len();
        tail.push_back(entry);
        while tail_bytes > TAIL_BYTES {
            tail_bytes -= tail.pop_front().map_or(0, |e| e.len());
            left_out += 1;
        }
    };
    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok((stream, bytes, cut)) => take(stream, bytes, cut),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_millis(20)),
        }
        if status.is_none() {
            // Not reaped yet, so the pid (and its group) is still the job's: safe to kill, as for the timeout.
            if interrupted.is_none() {
                if let Some(s) = watch.stop_signal() {
                    interrupted = Some(s);
                    if seat {
                        signal_group(child.id(), 15);
                        termed_at = Some(Instant::now());
                    } else {
                        kill_group(child.id());
                    }
                }
            }
            status = child.try_wait()?;
            if status.is_some() {
                exited_at = Some(Instant::now());
                watch.reaped();
            } else {
                if termed_at.map_or(false, |t| t.elapsed() > SEAT_STOP_GRACE) {
                    termed_at = None;
                    kill_group(child.id());
                }
                if deadline.map_or(false, |d| started.elapsed() > d) && !timed_out {
                    timed_out = true;
                    kill_group(child.id());
                }
                if let Some(a) = acc.as_mut() {
                    if last_proc.elapsed() >= Duration::from_secs(1) {
                        last_proc = Instant::now();
                        if let Some((rss_kb, cpu_s)) = report::process_tree_usage(child.id()) {
                            a.process(rss_kb, cpu_s);
                        }
                    }
                    if last_sys.elapsed() >= Duration::from_secs(5) {
                        last_sys = Instant::now();
                        a.system(report::system_sample());
                    }
                }
            }
        }
        // Done when the child is gone and the pipes closed; a grandchild holding a pipe open gets 2s of grace.
        if let Some(t) = exited_at {
            // (anything still queued is collected by the drain below)
            if readers.iter().all(|r| r.is_finished()) || t.elapsed() > Duration::from_secs(2) {
                break;
            }
        }
    }
    while let Ok((stream, bytes, cut)) = rx.try_recv() {
        take(stream, bytes, cut);
    }
    // The grace ran out with a pipe still open (a grandchild holds it, or the output callback was slow): whatever was
    // not read by now is not in the log, and the log says so instead of ending as if it were whole.
    let unread = if readers.iter().all(|r| r.is_finished()) { "" } else { "; a pipe was still open 2 s after exit, later output is not here" };
    if log_full {
        let note = format!("[praxis: the log was full at {} MiB; {left_out} lines were left out here; the last {} lines follow{unread}]", MAX_LOG_BYTES >> 20, tail.len());
        log.extend(log_line("err", &note));
        log.extend(tail.into_iter().flatten());
    } else if !unread.is_empty() {
        log.extend(log_line("err", "[praxis: the job's output was still held open 2 s after it exited; anything written later is not here]"));
    }
    cleanup();
    // The silence between the last output and the end counts too.
    max_gap = max_gap.max(exited_at.unwrap_or_else(Instant::now).saturating_duration_since(last_event).as_secs_f64());
    quiet.end(exited_at.unwrap_or_else(Instant::now).saturating_duration_since(started).as_secs_f64());
    if let Some(a) = acc.as_mut() {
        a.system(report::system_sample());
    }
    let timing = Timing { wall_s: started.elapsed().as_secs_f64(), queue_wait_s: queue_wait_s(job), start_to_first_output_s: first_out.map(|t| t.duration_since(started).as_secs_f64()), longest_silent_gap_s: max_gap, lines };
    let run_report = report::build_report(&rid, &timing, acc.as_ref(), if acc.is_some() { report::mem_total_mb() } else { None });
    let status = status.expect("loop exits only after the child exited");
    let (exit, signal) = (status.code(), status.signal());
    let nothing = if lines == 0 { " (no output at all)".to_string() } else if log_full { format!(" ({left_out} lines left out of the middle of the log)") } else { String::new() };
    let nothing = format!("{nothing}{}", quiet.note());
    let summary = if let (Some(s), true) = (interrupted, seat) {
        let how = if signal == Some(9) { "it did not end within 5 s and was killed" } else { "it ended" };
        format!("interrupted: praxis got {} and sent the seat SIGTERM; {how}; {lines} lines of output{nothing}", signal_name(s))
    } else if let Some(s) = interrupted {
        format!("interrupted: praxis got {} and killed the job; {lines} lines of output{nothing}", signal_name(s))
    } else if timed_out {
        format!("timed out after {}s and was killed; {lines} lines of output{nothing}", m.timeout_secs)
    } else if let Some(s) = signal {
        format!("killed by signal {s}; {lines} lines of output{nothing}")
    } else if remote && exit == Some(255) {
        format!("exit 255; {lines} lines of output{nothing}. 255 usually means ssh/limactl itself failed to connect, not the job")
    } else {
        format!("exit {}; {lines} lines of output{nothing}", exit.unwrap_or(-1))
    };
    Ok(Outcome { run: Run { id: rid, job: job.id.clone(), name: job.name.clone(), started_at, ended_at: clock::now_iso(), exit, signal, spawn_error: None, boundary_used: m.boundary, env_digest: digest, output_digest: sha256_hex(&log), output_bytes: log.len() as u64, approval: req.approval.clone(), summary, dry: req.dry, started_by: None }, log, report: run_report })
}

/// A seat: runs the job, and each time it exits starts it again after `backoff`, until praxis gets a stop signal
/// (`praxis stop`, or SIGTERM from whatever supervises praxis). One signature covers the whole stand: the restarts
/// are inside this one run. The returned outcome is the last start's, its log headed by a note of the earlier starts,
/// and its summary says how many starts there were. Each exit and restart is also said through `on_line`.
pub fn execute_seat(req: &RunRequest, limits: &crate::place::Limits, backoff: Duration, on_line: &mut dyn FnMut(&str, &str)) -> Result<Outcome> {
    // Held across the starts, so a stop signal between two starts is kept and seen.
    let outer = Watch::start();
    let started_at = clock::now_iso();
    let mut earlier: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    let mut starts = 0u64;
    loop {
        starts += 1;
        let out = execute_with(req, limits, on_line)?;
        if let Some(s) = outer.stop_signal() {
            return Ok(seat_outcome(out, started_at, starts, earlier, s, "while it ran"));
        }
        let note = format!("[praxis: seat exited ({}); starts again in {} s]", out.run.summary, backoff.as_secs());
        on_line("err", &note);
        earlier.push_back(format!("{}: {}", out.run.ended_at, out.run.summary));
        if earlier.len() > SEAT_HISTORY {
            earlier.pop_front();
        }
        let until = Instant::now() + backoff;
        while Instant::now() < until && outer.stop_signal().is_none() {
            std::thread::sleep(Duration::from_millis(50).min(until.saturating_duration_since(Instant::now())));
        }
        if let Some(s) = outer.stop_signal() {
            earlier.pop_back();
            return Ok(seat_outcome(out, started_at, starts, earlier, s, "between starts"));
        }
    }
}

/// The seat's outcome: the last start's run and log, the log headed by the earlier starts, the summary by the count.
/// It starts `interrupted:`, so the run reads as stopped (`Run::end_state`).
fn seat_outcome(mut out: Outcome, started_at: String, starts: u64, earlier: std::collections::VecDeque<String>, sig: i32, when: &str) -> Outcome {
    let mut log = vec![];
    if !earlier.is_empty() {
        log.extend(log_line("err", &format!("[praxis: seat start {starts}; the last {} starts before it: {}]", earlier.len(), Vec::from(earlier).join(" | "))));
    }
    log.extend(std::mem::take(&mut out.log));
    let last = out.run.summary.strip_prefix("interrupted: ").unwrap_or(&out.run.summary).to_string();
    out.run.summary = format!("interrupted: the seat stood for {starts} start{} until praxis got {} {when}; last start: {last}", if starts == 1 { "" } else { "s" }, signal_name(sig));
    out.run.started_at = started_at;
    out.run.output_digest = sha256_hex(&log);
    out.run.output_bytes = log.len() as u64;
    out.log = log;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{InputKind, InputSpec, Manifest};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// A session-boundary job whose PATH is a temp dir of fake tools, run under /bin/sh.
    fn setup(script: &str, tools: &[(&str, &str)]) -> (tempfile::TempDir, Job, Vec<u8>, BTreeMap<String, String>) {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        for (name, body) in tools {
            let p = bin.join(name);
            fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let m = Manifest { boundary: Boundary::Session, reason: Some("test".into()), flake: None, path: vec![bin.to_string_lossy().into()], vars: BTreeMap::new(), network: false, mounts: vec![], secrets: vec![], inputs: vec![], effect: "e".into(), undo: Some("u".into()), undo_script_sha256: None, timeout_secs: 10, target: None, requires: None, data: None, runs_on: None, dry_mode: false, args: vec![], agent: false, start_on_sign: None };
        let bytes = script.as_bytes().to_vec();
        let job = Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "seat-a".into(), kind: "legacy-script".into(), created_at: "x".into(), script_sha256: Some(sha256_hex(&bytes)), hands: None, manifest: m, sitting: None, supersedes: None, name: "legacy/test".into() };
        let caller: BTreeMap<String, String> = [("HOME", t.path().to_str().unwrap()), ("USER", "u"), ("PATH", "")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        (t, job, bytes, caller)
    }
    fn go(t: &tempfile::TempDir, job: &Job, bytes: &[u8], caller: &BTreeMap<String, String>, inputs: &BTreeMap<String, String>) -> Result<Outcome> {
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        execute(&RunRequest { job, script: bytes, caller_env: caller, inputs, work_dir: &work, interpreter: "/bin/sh", approval: None, dry: false, run_id: None, secrets: &BTreeMap::new() }, &mut |_, _| {})
    }
    fn go_with_secrets(t: &tempfile::TempDir, job: &Job, bytes: &[u8], caller: &BTreeMap<String, String>, secrets: &BTreeMap<String, String>) -> Result<Outcome> {
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        execute(&RunRequest { job, script: bytes, caller_env: caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/bin/sh", approval: None, dry: false, run_id: None, secrets }, &mut |_, _| {})
    }

    #[test]
    fn tools_resolve_from_the_manifest_path_even_when_the_caller_has_no_path() {
        // The 2026-11-07 failure: launched from Basis with no login PATH, `gh` and `chitin` were not found.
        let (t, job, bytes, caller) = setup("gh version; chitin say hi; echo \"PATH=$PATH\"", &[("gh", "echo gh-ok"), ("chitin", "echo chitin-ok \"$@\"")]);
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert_eq!(o.run.exit, Some(0), "{}", String::from_utf8_lossy(&o.log));
        let log = String::from_utf8_lossy(&o.log).to_string();
        assert!(log.contains("gh-ok") && log.contains("chitin-ok say hi"), "{log}");
        assert!(log.contains(&format!("PATH={}", job.manifest.path[0])), "PATH inside is exactly the manifest's: {log}");
    }

    #[test]
    fn a_missing_tool_is_a_recorded_failure_with_words_not_an_empty_one() {
        let (t, job, bytes, caller) = setup("nosuchtool --flag", &[]);
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert_eq!(o.run.exit, Some(127));
        assert!(!o.run.summary.is_empty() && o.run.summary.contains("exit 127"));
        assert!(String::from_utf8_lossy(&o.log).contains("nosuchtool"), "the shell's own complaint is kept");
    }

    #[test]
    fn every_local_run_carries_a_report_with_timing_and_a_reasoned_assessment() {
        let (t, job, bytes, caller) = setup("echo a\necho b", &[]);
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        let r = &o.report;
        assert_eq!(r.run, o.run.id);
        assert!(r.wall_s > 0.0 && r.start_to_first_output_s.is_some() && r.events_per_s.is_some() && r.longest_silent_gap_s >= 0.0, "{r:?}");
        assert!(r.start_to_first_output_s.unwrap() <= r.wall_s);
        assert!(r.sampled, "a local run is measured on its own host (individual samples may still be None)");
        assert!(!r.assessment_reason.is_empty());
        // resource numbers, when present, are sane; none are invented when a tool is missing
        if let Some(p) = r.mem_pressure_max {
            assert!((0.0..=100.0).contains(&p), "{p}");
        }
        if let Some(c) = r.cpu_s {
            assert!(c >= 0.0);
        }
    }

    #[test]
    fn a_spawn_failure_still_has_a_report() {
        let (t, job, bytes, caller) = setup("true", &[]);
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let o = execute(&RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/no/such/interpreter", approval: None, dry: false, run_id: None, secrets: &BTreeMap::new() }, &mut |_, _| {}).unwrap();
        assert_eq!((o.report.run.as_str(), o.report.sampled), (o.run.id.as_str(), false));
    }

    #[test]
    fn silence_is_still_described() {
        let (t, job, bytes, caller) = setup("exit 3", &[]);
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert_eq!(o.run.exit, Some(3));
        assert_eq!(o.run.summary, "exit 3; 0 lines of output (no output at all)");
        assert_eq!(o.run.output_digest, sha256_hex(&o.log));
    }

    #[test]
    fn a_local_job_is_told_which_praxis_runs_it() {
        let (t, job, bytes, caller) = setup("echo \"bin=$PRAXIS_BIN\"", &[]);
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        let log = String::from_utf8_lossy(&o.log).to_string();
        let exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert!(log.contains(&format!("bin={}\"", exe.to_string_lossy())), "{log}");
        // The digest covers what the job was given (PRAXIS_MODE included), never the binary's path.
        let mut given = build_env(&job.manifest, &caller, &BTreeMap::new());
        given.insert("PRAXIS_MODE".to_string(), "apply".to_string());
        assert_eq!(o.run.env_digest, env_digest(&given), "the binary's path is not part of the environment's digest");
    }

    #[test]
    fn a_silence_nobody_announced_is_named_in_the_summary() {
        let mut q = Quiet::default();
        q.line(0.5, "cloning");
        q.line(40.0, "cloned");
        assert_eq!(q.note(), "", "a silence of a minute or less is not flagged");
        q.line(130.0, "pushed");
        q.line(135.0, "praxis: waiting: checks of abc to pass; look 1 of 30 said not yet; next look in 20 s (at 12:00:00Z)");
        q.end(140.0);
        assert_eq!(q.note(), "; silent for 90 s without saying why");
        let mut q = Quiet::default();
        q.end(75.0);
        assert_eq!(q.note(), "; silent for 75 s without saying why", "a job silent from start to end");
    }

    #[test]
    fn an_announced_wait_is_not_a_silence_until_it_overruns() {
        let mut q = Quiet::default();
        q.line(1.0, "praxis: waiting: GitHub's rate limit refused gh api user (HTTP 403); retry 1 of 30; next look in 60 s (at 12:01:00Z)");
        q.line(80.0, "praxis: waiting: GitHub's rate limit refused gh api user (HTTP 403); retry 2 of 30; next look in 60 s (at 12:02:20Z)");
        q.line(240.0, "answered");
        assert_eq!(q.note(), "; silent for 160 s without saying why", "79 s after a 60 s wait is allowed; 160 s is not");
        let mut q = Quiet::default();
        q.line(1.0, "waiting for checks of abc123 (running: check); next look in 120 s");
        q.end(140.0);
        assert_eq!(q.note(), "", "a runner script's own announcement counts too");
        assert_eq!(announced_wait_s("next look in 20 s (at x)"), Some(20.0));
        for not in ["next look in s", "next look in 20 minutes", "look again soon", "next look in -5 s"] {
            assert_eq!(announced_wait_s(not), None, "{not}");
        }
    }

    #[test]
    fn a_spawn_failure_is_a_run_with_a_reason() {
        let (t, job, bytes, caller) = setup("true", &[]);
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let o = execute(&RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/no/such/interpreter", approval: None, dry: false, run_id: None, secrets: &BTreeMap::new() }, &mut |_, _| {}).unwrap();
        assert!(o.run.spawn_error.is_some() && o.run.exit.is_none() && !o.run.succeeded());
        assert!(o.run.summary.contains("/no/such/interpreter") && o.run.summary.contains("PATH was"));
    }

    #[test]
    fn a_changed_script_is_refused_before_anything_runs() {
        let (t, job, _bytes, caller) = setup("echo reviewed", &[]);
        let err = go(&t, &job, b"echo swapped", &caller, &BTreeMap::new()).err().unwrap().to_string();
        assert!(err.contains("script hash changed since review"), "{err}");
        assert!(!t.path().join("work").read_dir().map(|mut d| d.next().is_some()).unwrap_or(false), "no script file was even written");
    }

    /// Makes `name` an executable fake launcher in `dir` that runs the command after `--` (limactl) or the
    /// last argument through `sh -c` (ssh), locally, so quoting and stdin delivery are exercised for real.
    fn fake_launcher(dir: &Path, name: &str) -> String {
        let body = if name == "limactl" {
            "#!/bin/sh\nwhile [ \"$1\" != \"--\" ]; do shift; done\nshift\nexec \"$@\"\n"
        } else {
            // ssh: the remote shell runs as the target's login, whose HOME and USER are not the caller's.
            "#!/bin/sh\nfor a in \"$@\"; do last=\"$a\"; done\nHOME=/home/target USER=target LOGNAME=target exec /bin/sh -c \"$last\"\n"
        };
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p.to_string_lossy().to_string()
    }

    fn remote_job(b: Boundary) -> (tempfile::TempDir, Job, Vec<u8>, BTreeMap<String, String>) {
        let (t, mut job, bytes, caller) = setup("echo \"note=$NOTE\"; echo \"sec=$PRAXIS_SECRET_OP_ITEM\"; echo \"in=$PRAXIS_INPUT_WHO\"; echo \"path=$PATH\"; echo \"leak=${OP_SERVICE_ACCOUNT_TOKEN:-none}\"; echo \"home=$HOME user=$USER tmp=${TMPDIR:-unset}\"", &[]);
        job.manifest.boundary = b;
        job.manifest.target = Some("some-target".into());
        job.manifest.path = vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin".into()];
        job.manifest.vars.insert("NOTE".into(), "it's \"quoted\" $(whoami) `id`; done".into());
        job.manifest.inputs = vec![InputSpec { name: "WHO".into(), kind: InputKind::Word }];
        job.manifest.secrets = vec!["op-item".into()];
        (t, job, bytes, caller)
    }

    fn run_remote(t: &tempfile::TempDir, job: &Job, bytes: &[u8], caller: &BTreeMap<String, String>) -> Outcome {
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let inputs: BTreeMap<String, String> = [("WHO".to_string(), "bobby".to_string())].into();
        let secrets: BTreeMap<String, String> = [("op-item".to_string(), "s3cret value".to_string())].into();
        execute(&RunRequest { job, script: bytes, caller_env: caller, inputs: &inputs, work_dir: &work, interpreter: "/bin/sh", approval: None, dry: false, run_id: None, secrets: &secrets }, &mut |_, _| {}).unwrap()
    }

    fn check_remote(o: &Outcome, t: &tempfile::TempDir, boundary: Boundary) {
        let log = String::from_utf8_lossy(&o.log).to_string();
        assert_eq!(o.run.exit, Some(0), "{} / {log}", o.run.summary);
        assert!(log.contains("note=it's \\\"quoted\\\" $(whoami) `id`; done"), "the awkward var arrives literally: {log}");
        assert!(log.contains("in=bobby"), "{log}");
        assert!(log.contains("path=/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin"), "target PATH is the manifest's: {log}");
        assert!(log.contains("sec=***") && !log.contains("s3cret value"), "secret reached the job on stdin and was scrubbed from the output: {log}");
        assert!(log.contains("leak=none"), "the caller's OP token did not cross: {log}");
        assert_eq!(o.run.boundary_used, boundary);
        if boundary == Boundary::Remote {
            assert!(log.contains("home=/home/target user=target tmp=unset"), "a remote job runs with the target's own login, none of the Mac's: {log}");
        }
        assert!(!o.report.sampled && o.report.cpu_s.is_none() && o.report.peak_rss_mb.is_none() && o.report.assessment == crate::report::Assessment::Unknown, "a launcher's ps must not pass for the job's resources: {:?}", o.report);
        assert!(o.report.wall_s > 0.0, "timing is still recorded");
        assert!(!serde_json::to_string(&o.report).unwrap().contains("s3cret"));
        assert!(!serde_json::to_string(&o.run).unwrap().contains("s3cret"));
        assert!(!t.path().join("work").read_dir().unwrap().any(|e| fs::read_to_string(e.unwrap().path()).map_or(false, |s| s.contains("s3cret value"))), "no secret on local disk");
    }

    // Each launcher variable is set by exactly one test and never unset, so parallel tests cannot race on it.
    #[test]
    fn a_vm_job_runs_through_limactl_with_env_i_stdin_secrets_and_no_leaks() {
        if !Path::new("/usr/bin/env").exists() {
            eprintln!("skipped: no /usr/bin/env here (the fake launcher runs the remote command locally)");
            return;
        }
        let (t, job, bytes, mut caller) = remote_job(Boundary::Vm);
        caller.insert("OP_SERVICE_ACCOUNT_TOKEN".into(), "caller-token".into());
        let tools = t.path().join("tools");
        fs::create_dir_all(&tools).unwrap();
        std::env::set_var("PRAXIS_LIMACTL", fake_launcher(&tools, "limactl"));
        check_remote(&run_remote(&t, &job, &bytes, &caller), &t, Boundary::Vm);
    }

    #[test]
    fn a_remote_job_runs_through_ssh_with_one_quoted_command_string() {
        if !Path::new("/usr/bin/env").exists() {
            eprintln!("skipped: no /usr/bin/env here (the fake launcher runs the remote command locally)");
            return;
        }
        let (t, job, bytes, mut caller) = remote_job(Boundary::Remote);
        caller.insert("OP_SERVICE_ACCOUNT_TOKEN".into(), "caller-token".into());
        let tools = t.path().join("tools");
        fs::create_dir_all(&tools).unwrap();
        std::env::set_var("PRAXIS_SSH", fake_launcher(&tools, "ssh"));
        check_remote(&run_remote(&t, &job, &bytes, &caller), &t, Boundary::Remote);
    }


    fn secret_job(script: &str) -> (tempfile::TempDir, Job, Vec<u8>, BTreeMap<String, String>) {
        let (t, mut job, bytes, caller) = setup(script, &[]);
        job.manifest.secrets = vec!["op-item".into()];
        (t, job, bytes, caller)
    }

    #[test]
    fn secrets_must_be_resolved_and_must_be_exactly_the_named_ones() {
        let (t, job, bytes, caller) = secret_job("echo hi");
        let e = go(&t, &job, &bytes, &caller, &BTreeMap::new()).err().unwrap().to_string();
        assert!(e.contains("op-item") && e.contains("not resolved"), "{e}");
        let extra: BTreeMap<String, String> = [("op-item".to_string(), "s3cret-value".to_string()), ("other".to_string(), "x".to_string())].into();
        let e = go_with_secrets(&t, &job, &bytes, &caller, &extra).err().unwrap().to_string();
        assert!(e.contains("other") && e.contains("refusing to pass"), "{e}");
    }

    #[test]
    fn a_multi_line_secret_is_scrubbed_from_every_line_it_prints() {
        // A key file is the usual multi-line secret; output is scrubbed line by line, so the whole value never matches.
        let (t, job, bytes, caller) = secret_job("printf '%s\\n' \"$PRAXIS_SECRET_OP_ITEM\"");
        let key = "-----BEGIN KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nbm90LWEtcmVhbC1rZXktanVzdC1ieXRlcw\n-----END KEY-----";
        let secrets: BTreeMap<String, String> = [("op-item".to_string(), key.to_string())].into();
        let o = go_with_secrets(&t, &job, &bytes, &caller, &secrets).unwrap();
        assert!(o.run.succeeded(), "{}", o.run.summary);
        let log = String::from_utf8_lossy(&o.log).to_string();
        for part in key.lines() {
            assert!(!log.contains(part), "{part:?} leaked into the log: {log}");
        }
    }

    #[test]
    fn a_secret_reaches_the_job_as_one_variable_and_is_scrubbed_from_output_and_the_run() {
        let (t, job, bytes, caller) = secret_job("echo \"got=$PRAXIS_SECRET_OP_ITEM\"; echo \"again $PRAXIS_SECRET_OP_ITEM\" >&2; test -n \"$PRAXIS_SECRET_OP_ITEM\" && echo present");
        let secrets: BTreeMap<String, String> = [("op-item".to_string(), "s3cret-value".to_string())].into();
        let o = go_with_secrets(&t, &job, &bytes, &caller, &secrets).unwrap();
        let log = String::from_utf8_lossy(&o.log).to_string();
        assert!(log.contains("got=***") && log.contains("again ***") && log.contains("present"), "{log}");
        assert!(!log.contains("s3cret-value"), "{log}");
        let run = serde_json::to_string(&o.run).unwrap();
        assert!(!run.contains("s3cret-value"), "the Run record holds no secret: {run}");
        assert!(!t.path().join("work").read_dir().unwrap().any(|e| fs::read_to_string(e.unwrap().path()).map_or(false, |s| s.contains("s3cret-value"))), "no file under the work dir holds the secret after the run");
    }

    /// Needs a working `sandbox-exec`; skipped where it cannot run (for example inside a nix build).
    #[test]
    fn the_sandbox_blocks_home_reads_and_stray_writes_but_not_its_own_tmp() {
        if !crate::sandbox::available() {
            eprintln!("skipped: sandbox-exec cannot run here");
            return;
        }
        let (t, mut job, _b, mut caller) = setup("true", &[]);
        let home = fs::canonicalize(t.path()).unwrap();
        fs::write(home.join("secret"), "top secret").unwrap();
        caller.insert("HOME".into(), home.to_string_lossy().to_string());
        let script = "read x < \"$HOME/secret\" || echo blocked-read\necho y > \"$HOME/outside\" || echo blocked-write\necho z > \"$TMPDIR/ok\" && echo wrote-tmp\n";
        let bytes = script.as_bytes().to_vec();
        job.script_sha256 = Some(sha256_hex(&bytes));
        job.manifest.boundary = Boundary::Sandbox;
        job.manifest.path = vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin".into()];
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        let log = String::from_utf8_lossy(&o.log).to_string();
        assert!(log.contains("blocked-read") && log.contains("blocked-write") && log.contains("wrote-tmp"), "{log}");
        assert!(!home.join("outside").exists());
        assert_eq!(o.run.boundary_used, Boundary::Sandbox);
    }

    #[test]
    fn inputs_are_required_typed_and_closed() {
        let (t, mut job, bytes, caller) = setup("echo \"id=$PRAXIS_INPUT_CLIENT_ID\"", &[]);
        job.manifest.inputs = vec![InputSpec { name: "CLIENT_ID".into(), kind: InputKind::Word }];
        assert!(go(&t, &job, &bytes, &caller, &BTreeMap::new()).err().unwrap().to_string().contains("required"));
        let bad: BTreeMap<String, String> = [("CLIENT_ID".to_string(), "x; rm -rf ~".to_string())].into();
        assert!(go(&t, &job, &bytes, &caller, &bad).is_err());
        let extra: BTreeMap<String, String> = [("CLIENT_ID".to_string(), "abc".to_string()), ("OTHER".to_string(), "x".to_string())].into();
        assert!(go(&t, &job, &bytes, &caller, &extra).err().unwrap().to_string().contains("not declared"));
        let ok: BTreeMap<String, String> = [("CLIENT_ID".to_string(), "abc-1".to_string())].into();
        let o = go(&t, &job, &bytes, &caller, &ok).unwrap();
        assert!(String::from_utf8_lossy(&o.log).contains("id=abc-1"));
    }

    #[test]
    fn a_job_cannot_see_the_callers_secrets() {
        let (t, job, bytes, mut caller) = setup("echo \"tok=${OP_SERVICE_ACCOUNT_TOKEN:-unset}\"", &[]);
        caller.insert("OP_SERVICE_ACCOUNT_TOKEN".into(), "hunter2".into());
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        let log = String::from_utf8_lossy(&o.log).to_string();
        assert!(log.contains("tok=unset") && !log.contains("hunter2"), "{log}");
    }

    #[test]
    fn a_timeout_kills_and_says_so() {
        let (t, mut job, _b, caller) = setup("true", &[]);
        let bytes = b"while :; do :; done".to_vec();
        job.script_sha256 = Some(sha256_hex(&bytes));
        job.manifest.timeout_secs = 1;
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert!(o.run.summary.starts_with("timed out after 1s"), "{}", o.run.summary);
        assert!(!o.run.succeeded());
    }

    #[test]
    fn a_job_that_prints_without_end_cannot_grow_the_log_without_bound() {
        // 9000 lines of 1000 characters: more than MAX_LOG_BYTES once logged.
        let script = "x=aaaaaaaaaa; x=$x$x$x$x$x$x$x$x$x$x; x=$x$x$x$x$x$x$x$x$x$x\ni=0; while [ $i -lt 9000 ]; do echo $x; i=$((i+1)); done\necho the-end";
        let (t, job, bytes, caller) = setup(script, &[]);
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let mut streamed = 0u64;
        let mut last = String::new();
        let o = execute(&RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/bin/sh", approval: None, dry: false, run_id: None, secrets: &BTreeMap::new() }, &mut |_, l| {
            streamed += 1;
            last = l.to_string();
        })
        .unwrap();
        assert_eq!(o.run.exit, Some(0), "the job is not killed for being loud: {}", o.run.summary);
        assert!(o.log.len() <= MAX_LOG_BYTES, "the log is {} bytes, the limit is {MAX_LOG_BYTES}", o.log.len());
        assert_eq!(o.run.output_bytes, o.log.len() as u64);
        assert_eq!((streamed, last.as_str()), (9001, "the-end"), "every line is still streamed to whoever is watching");
        assert!(o.run.summary.contains("9001 lines of output") && o.run.summary.contains("lines left out of the middle of the log"), "{}", o.run.summary);
        let entries: Vec<String> = o.log.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice::<serde_json::Value>(l).expect("still whole NDJSON lines")["line"].as_str().unwrap().to_string()).collect();
        assert_eq!(entries.last().map(String::as_str), Some("the-end"), "the tail is kept, so the job's last words are on record");
        assert!(entries.first().map_or(false, |l| l.starts_with("aaaa")), "the head is kept too");
        let notes: Vec<&String> = entries.iter().filter(|l| l.starts_with("[praxis: the log was full")).collect();
        assert_eq!(notes.len(), 1, "one note between head and tail");
        let left_out: u64 = notes[0].split("; ").nth(1).and_then(|s| s.split(' ').next()).and_then(|n| n.parse().ok()).expect("the note says how many lines were left out");
        assert!(left_out > 0);
        assert_eq!(entries.len() as u64 - 1 + left_out, 9001, "kept lines and left-out lines add up to every line: {}", notes[0]);
    }

    #[test]
    fn a_very_long_line_is_cut_and_a_secret_split_by_the_cut_does_not_leak() {
        // 2^16 characters less five, then the secret: the cut at MAX_LINE_BYTES falls inside the secret.
        assert_eq!(MAX_LINE_BYTES, 1 << 16, "the script below builds its line for this limit");
        let (t, job, bytes, caller) = secret_job("x=a; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do x=$x$x; done\necho \"${x%?????}$PRAXIS_SECRET_OP_ITEM and more\"\necho short");
        let secrets: BTreeMap<String, String> = [("op-item".to_string(), "s3cret-value".to_string())].into();
        let o = go_with_secrets(&t, &job, &bytes, &caller, &secrets).unwrap();
        assert_eq!(o.run.exit, Some(0), "{}", o.run.summary);
        let lines: Vec<String> = String::from_utf8_lossy(&o.log).lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["line"].as_str().unwrap().to_string()).collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].len() <= MAX_LINE_BYTES + 100, "the long line was kept whole: {} bytes", lines[0].len());
        assert!(lines[0].ends_with("bytes]") && lines[0].contains("[praxis: line cut at"), "the cut is marked: ...{}", &lines[0][lines[0].len() - 60..]);
        assert!(!lines[0].contains("s3c"), "the half of the secret before the cut is not left in the log");
        assert_eq!(lines[1], "short", "the next line is read normally");
    }

    #[test]
    fn a_timeout_kills_what_the_job_started_too() {
        // The subshell is a child of the job's shell; killing only the shell would leave it to do its work.
        let sleep = real_sleep();
        let (t, mut job, bytes, caller) = setup("(sleep 3; echo late > \"$HOME/late\")", &[("sleep", sleep.as_str())]);
        job.manifest.timeout_secs = 1;
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert!(o.run.summary.starts_with("timed out after 1s"), "{}", o.run.summary);
        std::thread::sleep(Duration::from_secs(4));
        assert!(!t.path().join("late").exists(), "a timed-out job's subshell kept running and did its work");
    }

    /// A fake `sleep` tool body that runs the real one from the test's PATH (a nix build has no /bin/sleep).
    fn real_sleep() -> String {
        let found = std::env::var("PATH").unwrap_or_default().split(':').map(|d| Path::new(d).join("sleep")).find(|p| p.is_file());
        format!("exec {} \"$@\"", found.map_or("/bin/sleep".into(), |p| p.to_string_lossy().to_string()))
    }

    const INTERRUPT_DIR: &str = "PRAXIS_TEST_INTERRUPT_DIR";

    /// Not a test by itself: `a_stop_signal_to_praxis_kills_the_job_and_ends_the_run` runs it in a child process
    /// and signals that process. Without the variable it does nothing.
    #[test]
    #[ignore = "run by a_stop_signal_to_praxis_kills_the_job_and_ends_the_run in a child process"]
    fn interrupted_run_helper() {
        let Ok(dir) = std::env::var(INTERRUPT_DIR) else { return };
        let sleep = real_sleep();
        // The subshell says it started, so the signal comes while it is alive and has its work still to do.
        let (t, mut job, bytes, mut caller) = setup("(echo started > \"$HOME/started\"; sleep 3; echo late > \"$HOME/late\")", &[("sleep", sleep.as_str())]);
        job.manifest.timeout_secs = 30;
        caller.insert("HOME".into(), dir.clone());
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        fs::write(Path::new(&dir).join("summary"), &o.run.summary).unwrap();
    }

    #[test]
    fn a_stop_signal_to_praxis_kills_the_job_and_ends_the_run() {
        // The handlers are process-wide, so signalling this test process would hit every test running beside it
        // (and kill the harness if nothing caught it). The run happens in a child copy of this test binary and only
        // that child's pid is signalled.
        let me = std::env::current_exe().unwrap();
        let mut runs = vec![];
        for (sig, name) in STOP_SIGNALS {
            let d = tempfile::tempdir().unwrap();
            let out = fs::File::create(d.path().join("out")).unwrap();
            let mut cmd = Command::new(&me);
            cmd.args(["run::tests::interrupted_run_helper", "--exact", "--ignored", "--nocapture", "--test-threads=1"]).env(INTERRUPT_DIR, d.path()).stdout(out.try_clone().unwrap()).stderr(out);
            // The child starts with default handlers even if this process ignores a signal (as under nohup).
            // SAFETY: signal(2) is async-signal-safe and allocates nothing.
            unsafe {
                cmd.pre_exec(|| {
                    for (s, _) in STOP_SIGNALS {
                        signal(s, 0);
                    }
                    Ok(())
                });
            }
            runs.push((sig, name, d, cmd.spawn().unwrap()));
        }
        for (sig, name, d, c) in &mut runs {
            let until = Instant::now() + Duration::from_secs(30);
            while !d.path().join("started").exists() {
                if Instant::now() > until {
                    c.kill().ok();
                    panic!("the job never started: {}", fs::read_to_string(d.path().join("out")).unwrap_or_default());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            // SAFETY: kill(2) on the pid of our own unreaped child.
            assert_eq!(unsafe { kill(c.id() as i32, *sig) }, 0, "could not send {name}");
        }
        for (_, name, d, c) in &mut runs {
            let until = Instant::now() + Duration::from_secs(20);
            let status = loop {
                if let Some(s) = c.try_wait().unwrap() {
                    break s;
                }
                if Instant::now() > until {
                    c.kill().ok();
                    panic!("praxis did not end the run after {name}");
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let out = fs::read_to_string(d.path().join("out")).unwrap_or_default();
            assert!(status.success(), "praxis died of {name} instead of ending the run ({status:?}): {out}");
            let summary = fs::read_to_string(d.path().join("summary")).unwrap();
            assert!(summary.starts_with(&format!("interrupted: praxis got {name}")), "{summary}");
        }
        std::thread::sleep(Duration::from_secs(4));
        for (_, name, d, _) in &runs {
            assert!(!d.path().join("late").exists(), "after {name} the job's subshell kept running and did its work");
        }
    }

    const SEAT_DIR: &str = "PRAXIS_TEST_SEAT_DIR";

    /// Not a test by itself: `a_seat_starts_again_after_each_exit_and_a_stop_ends_it` runs it in a child process
    /// and signals that process. The seat exits twice, then stands; with `ignore` in the dir it ignores SIGTERM.
    #[test]
    #[ignore = "run by a_seat_starts_again_after_each_exit_and_a_stop_ends_it in a child process"]
    fn seat_helper() {
        let Ok(dir) = std::env::var(SEAT_DIR) else { return };
        let on_term = if Path::new(&dir).join("ignore").exists() { "trap '' TERM" } else { "trap 'echo termed > \"$HOME/termed\"; exit 0' TERM" };
        let script = format!("echo start >> \"$HOME/starts\"; n=0; while read l; do n=$((n+1)); done < \"$HOME/starts\"; [ $n -ge 3 ] || exit 1; {on_term}; echo up > \"$HOME/up\"; while :; do sleep 0.1; done");
        let (t, mut job, bytes, mut caller) = setup(&script, &[("sleep", real_sleep().as_str())]);
        job.kind = crate::model::SEAT_KIND.into();
        job.manifest.timeout_secs = 0;
        caller.insert("HOME".into(), dir.clone());
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let mut said = vec![];
        let req = RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/bin/sh", approval: None, dry: false, run_id: None, secrets: &BTreeMap::new() };
        let o = execute_seat(&req, &crate::place::Limits::NONE, Duration::from_millis(100), &mut |_, l| said.push(l.to_string())).unwrap();
        fs::write(Path::new(&dir).join("summary"), &o.run.summary).unwrap();
        fs::write(Path::new(&dir).join("said"), said.join("\n")).unwrap();
        fs::write(Path::new(&dir).join("log"), &o.log).unwrap();
    }

    #[test]
    fn a_seat_starts_again_after_each_exit_and_a_stop_ends_it() {
        // In a child copy of this binary, as for the stop-signal test: the handlers are process-wide.
        let me = std::env::current_exe().unwrap();
        let mut runs = vec![];
        for ignore in [false, true] {
            let d = tempfile::tempdir().unwrap();
            if ignore {
                fs::write(d.path().join("ignore"), "").unwrap();
            }
            let out = fs::File::create(d.path().join("out")).unwrap();
            let mut cmd = Command::new(&me);
            cmd.args(["run::tests::seat_helper", "--exact", "--ignored", "--nocapture", "--test-threads=1"]).env(SEAT_DIR, d.path()).stdout(out.try_clone().unwrap()).stderr(out);
            // SAFETY: signal(2) is async-signal-safe and allocates nothing.
            unsafe {
                cmd.pre_exec(|| {
                    for (s, _) in STOP_SIGNALS {
                        signal(s, 0);
                    }
                    Ok(())
                });
            }
            runs.push((ignore, d, cmd.spawn().unwrap()));
        }
        for (_, d, c) in &mut runs {
            let until = Instant::now() + Duration::from_secs(30);
            while !d.path().join("up").exists() {
                if Instant::now() > until {
                    c.kill().ok();
                    panic!("the seat never stood: {}", fs::read_to_string(d.path().join("out")).unwrap_or_default());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            // Up and past any deadline a zero timeout could mean: it has no deadline.
            std::thread::sleep(Duration::from_millis(300));
            assert!(c.try_wait().unwrap().is_none(), "the seat ended on its own");
            // SAFETY: kill(2) on the pid of our own unreaped child.
            assert_eq!(unsafe { kill(c.id() as i32, 15) }, 0);
        }
        for (ignore, d, c) in &mut runs {
            let until = Instant::now() + Duration::from_secs(20);
            let status = loop {
                if let Some(s) = c.try_wait().unwrap() {
                    break s;
                }
                if Instant::now() > until {
                    c.kill().ok();
                    panic!("praxis did not end the seat");
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let out = fs::read_to_string(d.path().join("out")).unwrap_or_default();
            assert!(status.success(), "praxis died instead of ending the seat ({status:?}): {out}");
            assert_eq!(fs::read_to_string(d.path().join("starts")).unwrap().lines().count(), 3, "two exits, two starts again");
            let summary = fs::read_to_string(d.path().join("summary")).unwrap();
            assert!(summary.starts_with("interrupted: the seat stood for 3 starts until praxis got SIGTERM while it ran; last start: praxis got SIGTERM and sent the seat SIGTERM;"), "{summary}");
            let said = fs::read_to_string(d.path().join("said")).unwrap();
            assert_eq!(said.matches("[praxis: seat exited (exit 1;").count(), 2, "{said}");
            assert!(said.contains("starts again in 0 s]"), "{said}");
            let log = fs::read_to_string(d.path().join("log")).unwrap();
            assert!(log.contains("seat start 3; the last 2 starts before it:"), "{log}");
            if *ignore {
                assert!(summary.contains("it did not end within 5 s and was killed"), "{summary}");
                assert!(!d.path().join("termed").exists());
            } else {
                assert!(summary.contains("; it ended;"), "{summary}");
                assert!(d.path().join("termed").exists(), "the seat was asked to end, not killed");
            }
        }
    }

    #[test]
    fn the_job_is_told_whether_it_is_a_dry_run() {
        let (t, job, bytes, caller) = setup("echo \"mode=$PRAXIS_MODE\"", &[]);
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        for dry in [true, false] {
            let o = execute(&RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/bin/sh", approval: None, dry, run_id: None, secrets: &BTreeMap::new() }, &mut |_, _| {}).unwrap();
            let want = if dry { "mode=dry" } else { "mode=apply" };
            assert!(String::from_utf8_lossy(&o.log).contains(want), "{}", String::from_utf8_lossy(&o.log));
            assert_eq!(o.run.dry, dry);
        }
    }

    #[test]
    fn output_streams_while_it_runs_and_is_logged_as_ndjson() {
        let (t, job, bytes, caller) = setup("echo one; echo two >&2; printf 'no newline'", &[]);
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let mut seen = vec![];
        let o = execute(&RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/bin/sh", approval: Some("ap1".into()), dry: false, run_id: None, secrets: &BTreeMap::new() }, &mut |s, l| seen.push(format!("{s}:{l}"))).unwrap();
        seen.sort();
        assert_eq!(seen, vec!["err:two", "out:no newline", "out:one"]);
        assert_eq!(o.log.split(|b| *b == b'\n').filter(|l| !l.is_empty()).count(), 3);
        assert_eq!(o.run.approval.as_deref(), Some("ap1"));
        assert_eq!(o.run.boundary_used, Boundary::Session);
    }

    #[test]
    fn a_phobos_job_runs_at_nice_10_with_two_build_jobs() {
        // Linux shows a process's niceness in /proc (field 19 of stat); elsewhere only the environment is checked.
        let nice = if cfg!(target_os = "linux") { "read -r a b c d e f g h i j k l m n o p q r nice rest < /proc/self/stat; echo \"nice=$nice\"" } else { "true" };
        let (t, mut job, bytes, caller) = setup(&format!("echo \"j=$MAKEFLAGS $CARGO_BUILD_JOBS $NIX_BUILD_CORES\"; {nice}"), &[]);
        job.manifest.vars.insert("MAKEFLAGS".into(), "-j64".into());
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let run = |limits: &crate::place::Limits| execute_with(&RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/bin/sh", approval: None, dry: false, run_id: None, secrets: &BTreeMap::new() }, limits, &mut |_, _| {}).unwrap();
        let o = run(&crate::place::NodeKind::Phobos.limits());
        let log = String::from_utf8_lossy(&o.log).to_string();
        assert_eq!(o.run.exit, Some(0), "{log}");
        assert!(log.contains("j=-j2 2 2"), "the node's -j limit wins over the manifest's: {log}");
        if cfg!(target_os = "linux") {
            let n: i32 = log.split("nice=").nth(1).and_then(|s| s.split('"').next()).and_then(|s| s.trim().parse().ok()).unwrap_or_else(|| panic!("{log}"));
            assert!(n >= 10, "the job runs at nice 10 or nicer: {log}");
        }
        let free = String::from_utf8_lossy(&run(&crate::place::Limits::NONE).log).to_string();
        assert!(free.contains("j=-j64  "), "a node with no limits leaves the job's own: {free}");
    }
}
