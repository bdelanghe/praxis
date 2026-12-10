//! Moving jobs to a node and results back, over one forced ssh command, with phobos always dialing out.
//!
//! Trust model (PLAN 8d): the channel is NOT trusted for execution. A node runs only what the approval in its
//! own chitin binds to the job's digest (`approval.rs`, unchanged); a pushed job can be queued there but never
//! run by the push. So this module only has to be safe against confusion and damage, and it is strict about it:
//! - every blob is re-hashed on arrival (a bundle with an altered blob is refused whole), and only the blobs
//!   an accepted event refers to are stored;
//! - each side accepts only the event kinds that direction may carry, only for the jobs placed on that node;
//! - events dedupe by the hash of their canonical line, so a re-sent bundle changes nothing;
//! - the control plane never takes a result for a job it did not place there, or a report that claims
//!   another node.
use crate::digest::sha256_hex;
use crate::fold::Snapshot;
use crate::journal::{Event, Journal};
use crate::model::{target_ok, Run, State};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum Line {
    Event { event: Event },
    Blob { sha: String, hex: String },
}

pub fn event_hash(e: &Event) -> String {
    sha256_hex(serde_json::to_string(e).expect("event serializes").as_bytes())
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        bail!("not hex");
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow!("bad hex: {e}"))).collect()
}

fn blob_line(j: &Journal, sha: &str) -> Result<Line> {
    Ok(Line::Blob { sha: sha.into(), hex: to_hex(&j.get_blob(sha)?) })
}

/// Checks every blob of a bundle against its name and holds them in memory. A blob whose bytes do not hash to
/// its name was altered: Err, and the whole bundle is refused. Nothing is stored here: a blob is written only
/// when an accepted event refers to it (`keep_blob`), so a bundle cannot leave unrelated bytes behind.
fn checked_blobs(lines: &[Line]) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut blobs = BTreeMap::new();
    for l in lines {
        if let Line::Blob { sha, hex } = l {
            let bytes = from_hex(hex)?;
            if sha256_hex(&bytes) != *sha {
                bail!("blob {sha} was altered in transit (its bytes hash to {})", sha256_hex(&bytes));
            }
            blobs.insert(sha.clone(), bytes);
        }
    }
    Ok(blobs)
}

/// Stores the bundle's copy of one blob, if the bundle carried it.
fn keep_blob(j: &Journal, blobs: &BTreeMap<String, Vec<u8>>, sha: &str) -> Result<()> {
    if let Some(bytes) = blobs.get(sha) {
        j.put_blob(bytes)?;
    }
    Ok(())
}

// ---- control plane -> node -----------------------------------------------------------------------------------------

/// Everything the node needs for the jobs placed on it: their `JobQueued`, the sittings they belong to, the
/// initial `Waiting` and any `Retired` state (withdrawal), and the script blobs.
pub fn push_lines(j: &Journal, node: &str) -> Result<Vec<Line>> {
    let events = j.load()?;
    let placed: BTreeSet<String> = events.iter().filter_map(|e| match e { Event::JobQueued { job, .. } if job.manifest.runs_on.as_deref() == Some(node) => Some(job.id.clone()), _ => None }).collect();
    let sittings: BTreeSet<String> = events.iter().filter_map(|e| match e { Event::JobQueued { job, .. } if placed.contains(&job.id) => job.sitting.as_ref().map(|s| s.id.clone()), _ => None }).collect();
    let mut out = vec![];
    let mut blobs = BTreeSet::new();
    for e in &events {
        let keep = match e {
            Event::JobQueued { job, .. } if placed.contains(&job.id) => {
                blobs.extend(job.script_sha256.iter().cloned().chain(job.manifest.undo_script_sha256.iter().cloned()));
                true
            }
            Event::SittingQueued { sitting, .. } => sittings.contains(&sitting.id),
            Event::StateSet { target, state, .. } => (placed.contains(target) || sittings.contains(target)) && matches!(state, State::Waiting | State::Retired),
            _ => false,
        };
        if keep {
            out.push(Line::Event { event: e.clone() });
        }
    }
    let mut lines: Vec<Line> = blobs.iter().map(|b| blob_line(j, b)).collect::<Result<_>>()?;
    lines.extend(out);
    Ok(lines)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PushOutcome {
    pub accepted: usize,
    pub duplicate: usize,
    pub rejected: Vec<String>,
}

/// On the node. `allow_secrets` false = this node has no secret source: jobs naming secrets are refused up front.
pub fn accept_push(j: &Journal, lines: &[Line], node: &str, allow_secrets: bool) -> Result<PushOutcome> {
    let blobs = checked_blobs(lines)?;
    let scripts = |job: &crate::model::Job| -> Vec<String> { job.script_sha256.iter().chain(job.manifest.undo_script_sha256.iter()).cloned().collect() };
    let have: BTreeSet<String> = j.load()?.iter().map(event_hash).collect();
    let snap = Snapshot::from_events(&j.load()?);
    let mut placed: BTreeSet<String> = snap.jobs.iter().filter(|x| x.manifest.runs_on.as_deref() == Some(node)).map(|x| x.id.clone()).collect();
    let mut sittings: BTreeSet<String> = snap.sittings.iter().map(|s| s.id.clone()).collect();
    let mut seen = have.clone();
    let mut out = PushOutcome::default();
    for l in lines {
        let Line::Event { event } = l else { continue };
        let h = event_hash(event);
        if seen.contains(&h) {
            // A job this node already holds may be sent again with its scripts, which restores one that went missing.
            if let Event::JobQueued { job, .. } = event {
                if placed.contains(&job.id) {
                    for sha in scripts(job) {
                        keep_blob(j, &blobs, &sha)?;
                    }
                }
            }
            out.duplicate += 1;
            continue;
        }
        let why: Option<String> = match event {
            Event::JobQueued { job, .. } => {
                if job.manifest.runs_on.as_deref() != Some(node) {
                    Some(format!("job {} is not placed on {node}", job.id))
                } else if let Err(e) = job.validate() {
                    Some(format!("job {} does not validate: {e}", job.id))
                } else if !allow_secrets && !job.manifest.secrets.is_empty() {
                    Some(format!("job {} names secrets and this node has no secret source", job.id))
                } else if scripts(job).iter().any(|s| !blobs.contains_key(s) && j.get_blob(s).is_err()) {
                    Some(format!("job {}: a script blob is missing or altered", job.id))
                } else {
                    // The scripts are stored before the job is recorded, so a job on the record always has them.
                    for sha in scripts(job) {
                        keep_blob(j, &blobs, &sha)?;
                    }
                    placed.insert(job.id.clone());
                    None
                }
            }
            Event::SittingQueued { sitting, .. } => {
                sittings.insert(sitting.id.clone());
                None
            }
            Event::StateSet { target, state, .. } if matches!(state, State::Waiting | State::Retired) => {
                if placed.contains(target) || sittings.contains(target) { None } else { Some(format!("state for {target}, which is not placed on {node}")) }
            }
            other => Some(format!("{} events do not travel to a node", kind_of(other))),
        };
        match why {
            None => {
                j.append(event)?;
                seen.insert(h);
                out.accepted += 1;
            }
            Some(w) => out.rejected.push(w),
        }
    }
    Ok(out)
}

fn kind_of(e: &Event) -> &'static str {
    match e {
        Event::JobQueued { .. } => "job-queued",
        Event::SittingQueued { .. } => "sitting-queued",
        Event::StateSet { .. } => "state-set",
        Event::RunRecorded { .. } => "run-recorded",
        Event::ReportRecorded { .. } => "report-recorded",
        Event::ApprovalConsumed { .. } => "approval-consumed",
        Event::NodeSeen { .. } => "node-seen",
        Event::RunStarted { .. } => "run-started",
    }
}

// ---- node -> control plane -----------------------------------------------------------------------------------------

/// The node's results after journal position `from`, and the position to ask from next time.
pub fn pull_lines(j: &Journal, node: &str, from: usize) -> Result<(Vec<Line>, usize)> {
    let events = j.load()?;
    let start = if from > events.len() { 0 } else { from };
    let mut lines = vec![];
    let mut blobs = BTreeSet::new();
    for e in &events[start..] {
        let keep = match e {
            Event::StateSet { .. } | Event::ReportRecorded { .. } | Event::ApprovalConsumed { .. } => true,
            Event::RunRecorded { run, .. } => {
                if run.output_bytes > 0 {
                    blobs.insert(run.output_digest.clone());
                }
                true
            }
            Event::NodeSeen { node: n, .. } => n.id == node,
            _ => false,
        };
        if keep {
            lines.push(Line::Event { event: e.clone() });
        }
    }
    let mut out: Vec<Line> = blobs.iter().filter_map(|b| blob_line(j, b).ok()).collect();
    out.extend(lines);
    Ok((out, events.len()))
}

#[derive(Debug, Default)]
pub struct PullOutcome {
    pub added: Vec<Event>,
    pub duplicate: usize,
    pub rejected: Vec<String>,
}

impl PullOutcome {
    /// Runs this pull brought in, for reporting to the asker. A dry run is not one: it applied nothing.
    pub fn finished_runs(&self) -> Vec<&Run> {
        self.added.iter().filter_map(|e| if let Event::RunRecorded { run, .. } = e { Some(run) } else { None }).filter(|r| !r.is_refusal() && !r.dry).collect()
    }
}

/// On the control plane. Only results for jobs it placed on `node` are taken.
pub fn accept_pull(j: &Journal, lines: &[Line], node: &str) -> Result<PullOutcome> {
    let blobs = checked_blobs(lines)?;
    let events = j.load()?;
    let snap = Snapshot::from_events(&events);
    let placed: BTreeSet<String> = snap.jobs.iter().filter(|x| x.manifest.runs_on.as_deref() == Some(node)).map(|x| x.id.clone()).collect();
    let mut runs: BTreeSet<String> = snap.runs.iter().filter(|r| placed.contains(&r.job)).map(|r| r.id.clone()).collect();
    let mut seen: BTreeSet<String> = events.iter().map(event_hash).collect();
    let mut out = PullOutcome::default();
    for l in lines {
        let Line::Event { event } = l else { continue };
        let h = event_hash(event);
        // The log of a run of a job placed on this node is kept, whether the run is new or was already on the
        // record without its log. No other blob a node sends is stored.
        if let Event::RunRecorded { run, .. } = event {
            if placed.contains(&run.job) {
                keep_blob(j, &blobs, &run.output_digest)?;
            }
        }
        if seen.contains(&h) {
            out.duplicate += 1;
            continue;
        }
        let why: Option<String> = match event {
            Event::StateSet { target, .. } => (!placed.contains(target)).then(|| format!("state for {target}, which was not placed on {node}")),
            Event::RunRecorded { run, .. } => {
                if placed.contains(&run.job) {
                    runs.insert(run.id.clone());
                    None
                } else {
                    Some(format!("run {} is for job {}, which was not placed on {node}", run.id, run.job))
                }
            }
            Event::ReportRecorded { report, .. } => {
                if report.node != node {
                    Some(format!("a report from {node} claims node {}", report.node))
                } else if !runs.contains(&report.run) {
                    Some(format!("report for run {}, which is not one of {node}'s", report.run))
                } else {
                    None
                }
            }
            Event::ApprovalConsumed { job, .. } => (!placed.contains(job)).then(|| format!("approval for {job}, which was not placed on {node}")),
            Event::NodeSeen { node: n, .. } => (n.id != node).then(|| format!("{node} announced a different node, {}", n.id)),
            other => Some(format!("{} events do not come back from a node", kind_of(other))),
        };
        match why {
            None => {
                j.append(event)?;
                seen.insert(h);
                out.added.push(event.clone());
            }
            Some(w) => out.rejected.push(w),
        }
    }
    Ok(out)
}

// ---- the wire: one request line, then NDJSON --------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Request {
    Push,
    Pull { from: usize },
}

#[derive(Clone)]
pub struct ServeCfg {
    pub node: String,
    pub allow_secrets: bool,
}

/// The forced command `praxis node-serve`: read one request (and a bundle for push), answer on `out`.
/// Errors are written as `{"ok":false,"error":..}` and also returned, so ssh exits non-zero.
pub fn serve(j: &Journal, cfg: &ServeCfg, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
    let r = (|| -> Result<()> {
        let mut first = String::new();
        input.read_line(&mut first)?;
        let req: Request = serde_json::from_str(first.trim()).context("the first line must be a request")?;
        match req {
            Request::Push => {
                let mut lines = vec![];
                for l in input.lines() {
                    let l = l?;
                    if !l.trim().is_empty() {
                        lines.push(serde_json::from_str::<Line>(&l).context("a bundle line")?);
                    }
                }
                let o = accept_push(j, &lines, &cfg.node, cfg.allow_secrets)?;
                writeln!(out, "{}", serde_json::json!({ "ok": true, "accepted": o.accepted, "duplicate": o.duplicate, "rejected": o.rejected }))?;
            }
            Request::Pull { from } => {
                let (lines, next) = pull_lines(j, &cfg.node, from)?;
                for l in lines {
                    writeln!(out, "{}", serde_json::to_string(&l)?)?;
                }
                writeln!(out, "{}", serde_json::json!({ "ok": true, "next": next }))?;
            }
        }
        Ok(())
    })();
    if let Err(e) = &r {
        let _ = writeln!(out, "{}", serde_json::json!({ "ok": false, "error": format!("{e:#}") }));
    }
    r
}

pub trait Transport {
    /// Sends `body` (a request line, then any bundle) and returns everything the far side wrote.
    fn call(&self, body: &[u8]) -> Result<Vec<u8>>;
}

/// `ssh <target> praxis node-serve` with a fixed environment. The far side's authorized_keys forces the command.
pub struct SshTransport {
    pub program: PathBuf,
    pub target: String,
    pub env: std::collections::BTreeMap<String, String>,
}

impl Transport for SshTransport {
    fn call(&self, body: &[u8]) -> Result<Vec<u8>> {
        if !target_ok(&self.target) {
            bail!("ssh target {:?} is not a plain host name", self.target);
        }
        let mut child = Command::new(&self.program)
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "StrictHostKeyChecking=yes", &self.target, "praxis node-serve"])
            .env_clear()
            .envs(&self.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("could not start {}", self.program.display()))?;
        let mut si = child.stdin.take().expect("piped");
        let body = body.to_vec();
        let writer = std::thread::spawn(move || {
            si.write_all(&body).ok();
        });
        let o = child.wait_with_output()?;
        writer.join().ok();
        if !o.status.success() {
            let tail = String::from_utf8_lossy(&o.stdout).lines().last().map(String::from).unwrap_or_default();
            bail!("ssh to {} failed ({}): {} {}", self.target, o.status, String::from_utf8_lossy(&o.stderr).trim(), tail);
        }
        Ok(o.stdout)
    }
}

fn cursor_path(j: &Journal, node: &str) -> PathBuf {
    j.dir().join("sync").join(format!("{node}.cursor"))
}

pub fn read_cursor(j: &Journal, node: &str) -> usize {
    std::fs::read_to_string(cursor_path(j, node)).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

fn write_cursor(j: &Journal, node: &str, n: usize) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let p = cursor_path(j, node);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p.parent().expect("has parent"))?;
    let tmp = p.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
    write!(f, "{n}")?;
    std::fs::rename(&tmp, &p)?;
    Ok(())
}

#[derive(Debug, Default)]
pub struct SyncReport {
    pub pushed_events: usize,
    pub push_accepted: usize,
    pub push_rejected: Vec<String>,
    pub pulled: PullOutcome,
}

/// One pass: push what is placed on `node`, then pull its results. The cursor moves only after the results
/// are safely appended, so a crash re-pulls (and dedupes) rather than loses.
pub fn sync_node(local: &Journal, node: &str, t: &dyn Transport) -> Result<SyncReport> {
    if !target_ok(node) {
        bail!("node id {node:?} is not a plain name");
    }
    let mut rep = SyncReport::default();

    let lines = push_lines(local, node)?;
    rep.pushed_events = lines.iter().filter(|l| matches!(l, Line::Event { .. })).count();
    let mut body = format!("{}\n", serde_json::to_string(&Request::Push)?).into_bytes();
    for l in &lines {
        body.extend_from_slice(serde_json::to_string(l)?.as_bytes());
        body.push(b'\n');
    }
    let resp = String::from_utf8_lossy(&t.call(&body)?).to_string();
    let last = resp.lines().rev().find(|l| !l.trim().is_empty()).ok_or_else(|| anyhow!("{node} answered the push with nothing"))?;
    let v: serde_json::Value = serde_json::from_str(last).with_context(|| format!("{node} answered the push with {last:?}"))?;
    if v["ok"] != true {
        bail!("{node} refused the push: {}", v["error"]);
    }
    rep.push_accepted = v["accepted"].as_u64().unwrap_or(0) as usize;
    rep.push_rejected = v["rejected"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();

    let from = read_cursor(local, node);
    let body = format!("{}\n", serde_json::to_string(&Request::Pull { from })?);
    let resp = String::from_utf8_lossy(&t.call(body.as_bytes())?).to_string();
    let mut lines: Vec<Line> = vec![];
    let mut next = None;
    for l in resp.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(l).with_context(|| format!("{node} sent {l:?}"))?;
        if v.get("ok").is_some() {
            if v["ok"] != true {
                bail!("{node} refused the pull: {}", v["error"]);
            }
            next = v["next"].as_u64().map(|n| n as usize);
        } else {
            lines.push(serde_json::from_value(v).with_context(|| format!("{node} sent a line that is not a bundle line: {l:?}"))?);
        }
    }
    let next = next.ok_or_else(|| anyhow!("{node}'s pull answer had no cursor; nothing was taken"))?;
    rep.pulled = accept_pull(local, &lines, node)?;
    write_cursor(local, node, next)?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Boundary;
    use crate::ops::{retire, QueueSpec};

    fn queue(j: &Journal, s: QueueSpec) -> Result<crate::model::Job> {
        crate::ops::queue(j, s, &crate::name::tests::spec())
    }

    /// The far side in-process: a second journal behind `serve`.
    struct Local {
        far: Journal,
        cfg: ServeCfg,
        tamper: bool,
    }
    impl Transport for Local {
        fn call(&self, body: &[u8]) -> Result<Vec<u8>> {
            let mut body = body.to_vec();
            if self.tamper {
                // flip one hex digit inside the first blob line
                let s = String::from_utf8_lossy(&body).to_string();
                let at = s.find("\"hex\":\"").map(|i| i + 7);
                if let Some(i) = at {
                    let mut b = s.into_bytes();
                    b[i] = if b[i] == b'0' { b'1' } else { b'0' };
                    body = b;
                }
            }
            let mut out = vec![];
            let r = serve(&self.far, &self.cfg, &mut std::io::Cursor::new(body), &mut out);
            if r.is_err() {
                bail!("far side failed: {}", String::from_utf8_lossy(&out));
            }
            Ok(out)
        }
    }

    struct World {
        _t: tempfile::TempDir,
        phobos: Journal,
        orthrus: Journal,
    }
    fn world() -> World {
        let t = tempfile::tempdir().unwrap();
        World { phobos: Journal::open(t.path().join("phobos")).unwrap(), orthrus: Journal::open(t.path().join("orthrus")).unwrap(), _t: t }
    }
    fn spec(title: &str, script: &str, runs_on: Option<&str>) -> QueueSpec {
        QueueSpec { name: crate::name::tests::fresh(), title: title.into(), why: "w".into(), asker: "seat-a".into(), kind: "legacy-script".into(), boundary: Some(Boundary::Session), reason: Some("t".into()), effect: "e".into(), undo: Some("u".into()), script: Some(script.as_bytes().to_vec()), runs_on: runs_on.map(String::from), ..Default::default() }
    }
    fn local(w: &World, allow_secrets: bool, tamper: bool) -> Local {
        Local { far: Journal::open(w.orthrus.dir()).unwrap(), cfg: ServeCfg { node: "orthrus".into(), allow_secrets }, tamper }
    }

    #[test]
    fn only_jobs_placed_on_the_node_travel_and_they_arrive_with_their_scripts() {
        let w = world();
        let on = queue(&w.phobos, spec("for orthrus", "echo on-orthrus", Some("orthrus"))).unwrap();
        let stay = queue(&w.phobos, spec("stays", "echo stays", None)).unwrap();
        let any = queue(&w.phobos, spec("anywhere", "echo any", Some("anywhere"))).unwrap();
        let rep = sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        assert_eq!((rep.push_accepted, rep.push_rejected.len()), (2, 0), "{rep:?}: the job and its initial Waiting state");
        let far = Snapshot::from_events(&w.orthrus.load().unwrap());
        assert_eq!(far.jobs.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(), vec![on.id.as_str()]);
        assert!(far.job(&stay.id).is_none() && far.job(&any.id).is_none(), "`None` and `anywhere` are never pushed");
        assert_eq!(w.orthrus.get_blob(on.script_sha256.as_ref().unwrap()).unwrap(), b"echo on-orthrus");
        // a second pass sends the same bundle and changes nothing
        let again = sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        assert_eq!(again.push_accepted, 0);
        assert_eq!(w.orthrus.load().unwrap().len(), 2);
    }

    #[test]
    fn a_blob_altered_in_transit_refuses_the_whole_bundle() {
        let w = world();
        queue(&w.phobos, spec("x", "echo reviewed", Some("orthrus"))).unwrap();
        let e = sync_node(&w.phobos, "orthrus", &local(&w, true, true)).unwrap_err().to_string();
        assert!(e.contains("altered in transit") || e.contains("bad hex") || e.contains("far side failed"), "{e}");
        assert!(w.orthrus.load().unwrap().is_empty(), "nothing was appended");
    }

    #[test]
    fn the_node_refuses_what_is_not_placed_on_it_or_names_secrets_it_cannot_resolve() {
        let w = world();
        let ok = queue(&w.phobos, spec("fine", "echo a", Some("orthrus"))).unwrap();
        let mut s = spec("secret", "echo b", Some("orthrus"));
        s.secrets = vec!["op-item".into()];
        let sec = queue(&w.phobos, s).unwrap();
        let rep = sync_node(&w.phobos, "orthrus", &local(&w, false, false)).unwrap();
        assert_eq!(rep.push_rejected.len(), 2, "the secret job and its Waiting state: {:?}", rep.push_rejected);
        assert!(rep.push_rejected[0].contains("no secret source"), "{:?}", rep.push_rejected);
        let far = Snapshot::from_events(&w.orthrus.load().unwrap());
        assert!(far.job(&ok.id).is_some() && far.job(&sec.id).is_none());

        // a bundle that smuggles a job for another node, or a result-type event, is refused by the node
        let other = queue(&w.phobos, spec("other", "echo c", Some("elsewhere"))).unwrap();
        let ev = w.phobos.load().unwrap();
        let sneaky: Vec<Line> = ev.iter().filter(|e| matches!(e, Event::JobQueued { job, .. } if job.id == other.id)).map(|e| Line::Event { event: e.clone() }).chain(std::iter::once(Line::Event { event: Event::ApprovalConsumed { at: "t".into(), approval: "x".into(), job: ok.id.clone() } })).collect();
        let o = accept_push(&w.orthrus, &sneaky, "orthrus", true).unwrap();
        assert_eq!(o.accepted, 0);
        assert!(o.rejected.iter().any(|r| r.contains("not placed on orthrus")) && o.rejected.iter().any(|r| r.contains("do not travel")), "{:?}", o.rejected);
    }

    #[test]
    fn retire_propagates_so_the_mirror_empties_itself() {
        let w = world();
        let job = queue(&w.phobos, spec("old", "echo", Some("orthrus"))).unwrap();
        sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        assert_eq!(Snapshot::from_events(&w.orthrus.load().unwrap()).q_waiting(crate::fold::Page::first()).len(), 1);
        retire(&w.phobos, &job.id, "claude-break-glass", "superseded").unwrap();
        sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        let far = Snapshot::from_events(&w.orthrus.load().unwrap());
        assert!(far.q_waiting(crate::fold::Page::first()).is_empty());
        assert_eq!(far.state_of(&job.id), State::Retired);
    }

    /// Fake what runs on the node: it ran the job, recorded the run, a report and the approval it used.
    fn orthrus_ran(w: &World, job_id: &str, ok: bool) -> String {
        let run = Run { id: "abcdefabcdef".into(), job: job_id.into(), name: String::new(), started_at: "2026-11-07T10:00:00Z".into(), ended_at: "2026-11-07T10:00:05Z".into(), exit: Some(if ok { 0 } else { 3 }), signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: "e".into(), output_digest: w.orthrus.put_blob(b"{\"stream\":\"out\",\"line\":\"hi\"}\n").unwrap(), output_bytes: 30, approval: Some("ap1".into()), summary: "exit 0; 1 lines of output".into(), dry: false };
        let rep = crate::report::build_report(&run.id, &crate::report::Timing { wall_s: 5.0, lines: 1, ..Default::default() }, None, None);
        let mut rep = rep;
        rep.node = "orthrus".into();
        w.orthrus.append(&Event::ApprovalConsumed { at: "2026-11-07T10:00:00Z".into(), approval: "ap1".into(), job: job_id.into() }).unwrap();
        w.orthrus.append(&Event::StateSet { at: "2026-11-07T10:00:00Z".into(), target: job_id.into(), state: State::Running, by: "praxis".into(), reason: "run started".into() }).unwrap();
        w.orthrus.append(&Event::RunRecorded { at: "2026-11-07T10:00:05Z".into(), run: run.clone() }).unwrap();
        w.orthrus.append(&Event::ReportRecorded { at: "2026-11-07T10:00:05Z".into(), report: rep }).unwrap();
        w.orthrus.append(&Event::StateSet { at: "2026-11-07T10:00:05Z".into(), target: job_id.into(), state: if ok { State::Done } else { State::Failed }, by: "praxis".into(), reason: "x".into() }).unwrap();
        run.output_digest
    }

    #[test]
    fn results_come_back_scoped_deduped_and_with_their_logs() {
        let w = world();
        let job = queue(&w.phobos, spec("job", "echo", Some("orthrus"))).unwrap();
        sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        let log = orthrus_ran(&w, &job.id, true);
        let rep = sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        assert!(rep.pulled.rejected.is_empty(), "{:?}", rep.pulled.rejected);
        assert_eq!(rep.pulled.finished_runs().len(), 1);
        let snap = Snapshot::from_events(&w.phobos.load().unwrap());
        assert_eq!(snap.state_of(&job.id), State::Done, "the control plane now sees it done");
        assert_eq!(snap.q_job_reports(&job.id, crate::fold::Page::first()).len(), 1);
        assert_eq!(snap.q_job_reports(&job.id, crate::fold::Page::first())[0].node, "orthrus");
        assert_eq!(w.phobos.get_blob(&log).unwrap(), b"{\"stream\":\"out\",\"line\":\"hi\"}\n", "the log came with the run");
        assert!(snap.q_waiting(crate::fold::Page::first()).is_empty());
        // nothing new: the cursor moved, and even a replay would dedupe
        let again = sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        assert!(again.pulled.added.is_empty());
        std::fs::remove_file(w.phobos.dir().join("sync").join("orthrus.cursor")).unwrap();
        let replay = sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        assert!(replay.pulled.added.is_empty() && replay.pulled.duplicate > 0, "a lost cursor re-pulls everything and changes nothing");
    }

    #[test]
    fn a_refusal_recorded_on_the_node_comes_home_as_a_fact_but_is_never_reported_as_a_run() {
        let w = world();
        let job = queue(&w.phobos, spec("job", "echo", Some("orthrus"))).unwrap();
        sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        let now = "2026-11-07T10:00:00Z".to_string();
        let refusal = Run { id: "111111111111".into(), job: job.id.clone(), name: job.name.clone(), started_at: now.clone(), ended_at: now.clone(), exit: None, signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: String::new(), output_digest: crate::digest::sha256_hex(b""), output_bytes: 0, approval: None, summary: "refused: NOT-APPROVED: nothing signed for this job; approve it first".into(), dry: false };
        assert!(refusal.is_refusal());
        w.orthrus.append(&Event::RunRecorded { at: now, run: refusal }).unwrap();
        orthrus_ran(&w, &job.id, true);
        let rep = sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        let snap = Snapshot::from_events(&w.phobos.load().unwrap());
        let runs = snap.q_job_runs(&job.id, crate::fold::Page::first());
        assert_eq!(runs.len(), 2, "the refusal and the real run are both on the record, once each");
        assert_ne!(runs[0].id, runs[1].id);
        let reported: Vec<&str> = rep.pulled.finished_runs().iter().map(|r| r.id.as_str()).collect();
        assert_eq!(reported, vec!["abcdefabcdef"], "only the execution is reported to the asker");
        // pulling again adds nothing: no run is recorded twice
        let again = sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        assert!(again.pulled.added.is_empty());
        assert_eq!(Snapshot::from_events(&w.phobos.load().unwrap()).q_job_runs(&job.id, crate::fold::Page::first()).len(), 2);
    }

    #[test]
    fn the_control_plane_ignores_results_it_did_not_ask_for() {
        let w = world();
        let mine = queue(&w.phobos, spec("mine", "echo", Some("orthrus"))).unwrap();
        let theirs = queue(&w.phobos, spec("not on orthrus", "echo", None)).unwrap();
        sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        // the node claims results for a job that was never placed on it, and a report under another node's name
        orthrus_ran(&w, &theirs.id, false);
        let forged = crate::report::build_report("abcdefabcdef", &crate::report::Timing::default(), None, None);
        let mut forged = forged;
        forged.node = "phobos".into();
        w.orthrus.append(&Event::ReportRecorded { at: "t".into(), report: forged }).unwrap();
        let rep = sync_node(&w.phobos, "orthrus", &local(&w, true, false)).unwrap();
        let snap = Snapshot::from_events(&w.phobos.load().unwrap());
        assert_eq!(snap.state_of(&theirs.id), State::Waiting, "a job nobody placed on orthrus cannot be moved by it");
        assert!(snap.q_job_runs(&theirs.id, crate::fold::Page::first()).is_empty());
        assert!(rep.pulled.rejected.iter().any(|r| r.contains("not placed")), "{:?}", rep.pulled.rejected);
        assert!(rep.pulled.rejected.iter().any(|r| r.contains("claims node") || r.contains("not one of")), "{:?}", rep.pulled.rejected);
        assert_eq!(snap.state_of(&mine.id), State::Waiting);
        // the node never sends a JobQueued back, and the control plane would not take one if it did
        let smuggled = Line::Event { event: Event::JobQueued { at: "t".into(), job: snap.job(&theirs.id).unwrap().clone() } };
        let o = accept_pull(&w.phobos, &[smuggled], "orthrus").unwrap();
        assert!(o.added.is_empty() && o.rejected[0].contains("do not come back"), "{:?}", o.rejected);
    }

    #[test]
    fn a_bundle_leaves_behind_only_the_blobs_its_accepted_events_refer_to() {
        let w = world();
        let blob = |bytes: &[u8]| Line::Blob { sha: sha256_hex(bytes), hex: to_hex(bytes) };
        let stored = |j: &Journal| std::fs::read_dir(j.dir().join("blobs")).unwrap().count();

        // to the node: a blob nothing refers to, and a job for another node together with its script
        let other = queue(&w.phobos, spec("other", "echo for-elsewhere", Some("elsewhere"))).unwrap();
        let mine = queue(&w.phobos, spec("mine", "echo for-orthrus", Some("orthrus"))).unwrap();
        let mut bundle = vec![blob(b"filler nobody asked for"), blob(b"echo for-elsewhere")];
        bundle.extend(push_lines(&w.phobos, "orthrus").unwrap());
        bundle.extend(w.phobos.load().unwrap().into_iter().filter(|e| matches!(e, Event::JobQueued { job, .. } if job.id == other.id)).map(|event| Line::Event { event }));
        let o = accept_push(&w.orthrus, &bundle, "orthrus", true).unwrap();
        assert_eq!((o.accepted, o.rejected.len()), (2, 1), "{o:?}");
        assert_eq!(w.orthrus.get_blob(mine.script_sha256.as_ref().unwrap()).unwrap(), b"echo for-orthrus", "the accepted job has its script");
        assert_eq!(stored(&w.orthrus), 1, "the filler and the refused job's script were not kept");

        // from the node: a blob nothing refers to, and a run (with its log) for a job that was never placed there
        let before = stored(&w.phobos);
        let log = b"{\"stream\":\"out\",\"line\":\"x\"}\n";
        let run = Run { id: "abcdefabcdef".into(), job: "ffffffffffff".into(), name: String::new(), started_at: "t".into(), ended_at: "t".into(), exit: Some(0), signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: "e".into(), output_digest: sha256_hex(log), output_bytes: log.len() as u64, approval: None, summary: "exit 0".into(), dry: false };
        let o = accept_pull(&w.phobos, &[blob(b"more filler"), blob(log), Line::Event { event: Event::RunRecorded { at: "t".into(), run } }], "orthrus").unwrap();
        assert!(o.added.is_empty() && o.rejected.len() == 1, "{:?}", o.rejected);
        assert_eq!(stored(&w.phobos), before, "a node cannot fill the control plane's blob store");
    }

    #[test]
    fn a_bad_cursor_start_and_garbage_requests_are_handled() {
        let w = world();
        let cfg = ServeCfg { node: "orthrus".into(), allow_secrets: true };
        let mut out = vec![];
        assert!(serve(&w.orthrus, &cfg, &mut std::io::Cursor::new(b"not json\n".to_vec()), &mut out).is_err());
        assert!(String::from_utf8_lossy(&out).contains("\"ok\":false"));
        let (lines, next) = pull_lines(&w.orthrus, "orthrus", 999).unwrap();
        assert!(lines.is_empty() && next == 0, "a cursor ahead of the journal restarts from the top");
        assert!(sync_node(&w.phobos, "bad node;", &local(&w, true, false)).is_err());
    }
}
