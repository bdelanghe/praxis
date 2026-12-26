//! Moving jobs to a node and results back, over one forced ssh command, with phobos always dialing out.
//!
//! Trust model (PLAN 8d): the channel is NOT trusted for execution. A node runs only what the approval in its
//! own chitin binds to the job's digest (`approval.rs`, unchanged); a pushed job can be queued there but never
//! run by the push. So this module only has to be safe against confusion and damage, and it is strict about it:
//! - every blob is re-hashed on arrival (a bundle with an altered blob is refused whole), and only the blobs
//!   an accepted event refers to are stored;
//! - each side accepts only the event kinds that direction may carry, only for the jobs placed on that node;
//! - a job signed `runs_on: anywhere` travels only to the node the chooser picked, with that pick (`JobPlaced`), and
//!   the node takes it only if its own chooser picks it too (`place::picks_itself`);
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

/// The dispatch half of placement: every waiting job signed `runs_on: anywhere` that has no placement yet and that
/// the chooser, over this journal's node facts, places on `node` gets its placement recorded here (`JobPlaced`).
/// That record is the claim: from now on the job goes to `node` only, even if the chooser would later pick another.
/// Returns the ids placed by this call, and a line for each job the chooser picks `node` for that is left here.
///
/// It holds the start lock (`ops::start_lock`) from reading the record to writing the placements, so no start on
/// this node can use a job's sign between the two: a run consumes and sets Running under the same lock. A job a sign
/// was ever used for here (`ApprovalConsumed`), or with a run still open, is not placed: it was this node's to run.
/// Each placement says so (`uses_checked`), and that is the word the receiving node needs before it takes the job.
pub fn dispatch(j: &Journal, node: &str) -> Result<(Vec<String>, Vec<String>)> {
    let _hold = crate::ops::start_lock(j)?;
    let snap = Snapshot::from_events(&j.load()?);
    let open: BTreeSet<&str> = snap.open_starts().into_iter().map(|s| s.job.as_str()).collect();
    let (mut placed, mut kept) = (vec![], vec![]);
    for job in snap.jobs.iter().filter(|x| x.manifest.runs_on.as_deref() == Some("anywhere") && snap.placement(&x.id).is_none() && snap.state_of(&x.id) == State::Waiting) {
        if let Ok((id, why)) = crate::place::choose(&snap.nodes, job) {
            if id != node {
                continue;
            }
            if snap.consumed.iter().any(|u| u.job == job.id) {
                kept.push(format!("job {} is not sent to {node}: a sign for it was already used", job.id));
            } else if open.contains(job.id.as_str()) {
                kept.push(format!("job {} is not sent to {node}: a run of it is still open", job.id));
            } else {
                j.append(&Event::JobPlaced { at: crate::clock::now_iso(), job: job.id.clone(), node: node.into(), why, uses_checked: true })?;
                placed.push(job.id.clone());
            }
        }
    }
    Ok((placed, kept))
}

/// Everything the node needs for the jobs placed on it: their `JobQueued`, the placement of an `anywhere` job, the
/// sittings they belong to, the initial `Waiting` and any `Retired` state (withdrawal), and the script blobs.
pub fn push_lines(j: &Journal, node: &str) -> Result<Vec<Line>> {
    let events = j.load()?;
    let placed = Snapshot::from_events(&events).placed_on(node);
    let sittings: BTreeSet<String> = events.iter().filter_map(|e| match e { Event::JobQueued { job, .. } if placed.contains(&job.id) => job.sitting.as_ref().map(|s| s.id.clone()), _ => None }).collect();
    let mut out = vec![];
    let mut blobs = BTreeSet::new();
    for e in &events {
        let keep = match e {
            Event::JobQueued { job, .. } if placed.contains(&job.id) => {
                blobs.extend(job.script_sha256.iter().cloned().chain(job.manifest.undo_script_sha256.iter().cloned()));
                true
            }
            // Only the placement that counts (the first) travels, and only to the node it names.
            Event::JobPlaced { job, node: n, .. } => placed.contains(job) && n == node && !out.iter().any(|l| matches!(l, Line::Event { event: Event::JobPlaced { job: o, .. } } if o == job)),
            Event::SittingQueued { sitting, .. } => sittings.contains(&sitting.id),
            Event::StateSet { target, state, .. } => (placed.contains(target) || sittings.contains(target)) && matches!(state, State::Waiting | State::Retired),
            // A use of a sign for the job, wherever it was made: the node counts it as used (`ops::sign_use`).
            Event::ApprovalConsumed { job, .. } => placed.contains(job),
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
    let mut placed = snap.placed_on(node);
    // Where the control plane placed each `anywhere` job: what this node already holds, else the bundle's first.
    let mut placement: BTreeMap<String, String> = BTreeMap::new();
    for l in lines {
        if let Line::Event { event: Event::JobPlaced { job, node: n, .. } } = l {
            placement.entry(job.clone()).or_insert_with(|| snap.placement(job).map_or_else(|| n.clone(), |(held, _)| held.to_string()));
        }
    }
    let mut sittings: BTreeSet<String> = snap.sittings.iter().map(|s| s.id.clone()).collect();
    let mut seen = have.clone();
    // Placements appended ahead of their job: counted as accepted then, not as duplicates when their line comes up.
    let mut early: BTreeSet<String> = BTreeSet::new();
    let mut out = PushOutcome::default();
    for l in lines {
        let Line::Event { event } = l else { continue };
        let h = event_hash(event);
        if early.remove(&h) {
            continue;
        }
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
                let anywhere = job.manifest.runs_on.as_deref() == Some("anywhere");
                let at = placement.get(&job.id).map(String::as_str).or_else(|| snap.placement(&job.id).map(|(n, _)| n));
                if anywhere && at.is_none() {
                    Some(format!("job {} is signed runs_on anywhere and came with no placement; sync-node sends it only to the node the chooser picked", job.id))
                } else if anywhere && at != Some(node) {
                    Some(format!("job {} was placed by the chooser on {}, not {node}; it runs there, once", job.id, at.unwrap_or_default()))
                } else if !anywhere && job.manifest.runs_on.as_deref() != Some(node) {
                    Some(format!("job {} is not placed on {node}", job.id))
                } else if let Some(why) = anywhere.then(|| crate::place::picks_itself(&snap, job, node).err()).flatten() {
                    Some(format!("job {} was sent to {node}, which refuses it: {why}", job.id))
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
                    // The claim goes on the record before the job, so an `anywhere` job here always has its placement.
                    let claim = lines.iter().find_map(|l| match l {
                        Line::Event { event: e @ Event::JobPlaced { job: o, node: n, .. } } if *o == job.id && n == node => Some(e),
                        _ => None,
                    });
                    if let Some(e) = claim.filter(|_| anywhere) {
                        let ch = event_hash(e);
                        if seen.insert(ch.clone()) {
                            j.append(e)?;
                            out.accepted += 1;
                            early.insert(ch);
                        }
                    }
                    placed.insert(job.id.clone());
                    None
                }
            }
            // Every placement this node takes went on the record with its job, above.
            Event::JobPlaced { job, node: n, .. } => Some(if n != node { format!("a placement of job {job} on {n} does not travel to {node}") } else { format!("a placement of job {job}, which {node} did not take") }),
            Event::SittingQueued { sitting, .. } => {
                sittings.insert(sitting.id.clone());
                None
            }
            Event::StateSet { target, state, .. } if matches!(state, State::Waiting | State::Retired) => {
                if placed.contains(target) || sittings.contains(target) { None } else { Some(format!("state for {target}, which is not placed on {node}")) }
            }
            // A use made elsewhere is only ever a narrowing here: the gate then refuses that sign (`ops::sign_use`).
            Event::ApprovalConsumed { job, .. } => {
                if placed.contains(job) { None } else { Some(format!("a use of a sign for job {job}, which is not placed on {node}")) }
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
        Event::JobPlaced { .. } => "job-placed",
        Event::RunStarted { .. } => "run-started",
        Event::ScriptImported { .. } => "script-imported",
        Event::ScriptRetired { .. } => "script-retired",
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
    let placed = snap.placed_on(node);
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
                crate::out::json_line_to(out, &serde_json::json!({ "ok": true, "accepted": o.accepted, "duplicate": o.duplicate, "rejected": o.rejected }))?;
            }
            Request::Pull { from } => {
                let (lines, next) = pull_lines(j, &cfg.node, from)?;
                for l in lines {
                    crate::out::json_line_to(out, &l)?;
                }
                crate::out::json_line_to(out, &serde_json::json!({ "ok": true, "next": next }))?;
            }
        }
        Ok(())
    })();
    if let Err(e) = &r {
        // One line, every hidden character escaped (Shown), then written by the one JSON writer.
        let _ = crate::out::json_line_to(out, &serde_json::json!({ "ok": false, "error": crate::chitin::Shown::new(&format!("{e:#}")).into_string() }));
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
    /// `anywhere` jobs this pass placed on the node (the chooser's pick, now its claim) and sent there.
    pub dispatched: Vec<String>,
    /// `anywhere` jobs the chooser picks the node for that were not placed, each with why (`dispatch`).
    pub kept: Vec<String>,
    pub pulled: PullOutcome,
}

/// One pass: place on `node` the `anywhere` jobs the chooser picks it for, push what is placed on it, then pull its
/// results. The cursor moves only after the results are safely appended, so a crash re-pulls (and dedupes) rather
/// than loses.
pub fn sync_node(local: &Journal, node: &str, t: &dyn Transport) -> Result<SyncReport> {
    if !target_ok(node) {
        bail!("node id {node:?} is not a plain name");
    }
    let mut rep = SyncReport::default();
    let push = push_request(local, node)?;
    rep.dispatched = push.dispatched;
    rep.kept = push.kept;
    rep.pushed_events = push.events;
    let (accepted, rejected) = take_push_answer(node, &t.call(&push.body)?)?;
    rep.push_accepted = accepted;
    rep.push_rejected = rejected;
    rep.pulled = take_pull_answer(local, node, &t.call(&pull_request(local, node)?)?)?;
    Ok(rep)
}

/// The push half's request: what `node-serve` on `node` reads. Building it places on `node` the `anywhere` jobs the
/// chooser picks it for (`dispatch`), so the claim is journaled before anything leaves.
#[derive(Debug, Default)]
pub struct PushRequest {
    pub body: Vec<u8>,
    pub events: usize,
    pub dispatched: Vec<String>,
    pub kept: Vec<String>,
}

/// `sync_node`'s halves, apart, for a carrier that cannot answer in the same call (a message, not a pipe): build a
/// request here, move its bytes to the node's `node-serve` by any means, and give what it wrote to the matching
/// `take_*_answer`. The carrier is no more trusted than ssh is: every check stays in `accept_push` on the node and in
/// `accept_pull` here, and a late, repeated or reordered answer only dedupes.
pub fn push_request(local: &Journal, node: &str) -> Result<PushRequest> {
    if !target_ok(node) {
        bail!("node id {node:?} is not a plain name");
    }
    let (dispatched, kept) = dispatch(local, node)?;
    let lines = push_lines(local, node)?;
    let events = lines.iter().filter(|l| matches!(l, Line::Event { .. })).count();
    // Through the one JSON writer (out::json): lossless, so the node's journal stores the same event.
    let mut body = crate::out::json_bytes(&Request::Push)?;
    body.push(b'\n');
    for l in &lines {
        body.extend_from_slice(&crate::out::json_bytes(l)?);
        body.push(b'\n');
    }
    Ok(PushRequest { body, events, dispatched, kept })
}

/// Reads the node's answer to a push: how many events it took, and what it turned away and why.
pub fn take_push_answer(node: &str, answer: &[u8]) -> Result<(usize, Vec<String>)> {
    let resp = String::from_utf8_lossy(answer).to_string();
    let last = resp.lines().rev().find(|l| !l.trim().is_empty()).ok_or_else(|| anyhow!("{node} answered the push with nothing"))?;
    let v: serde_json::Value = serde_json::from_str(last).with_context(|| format!("{node} answered the push with {last:?}"))?;
    if v["ok"] != true {
        bail!("{node} refused the push: {}", v["error"]);
    }
    let accepted = v["accepted"].as_u64().unwrap_or(0) as usize;
    let rejected = v["rejected"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    Ok((accepted, rejected))
}

/// The pull half's request: results from this journal's cursor for `node` on.
pub fn pull_request(local: &Journal, node: &str) -> Result<Vec<u8>> {
    if !target_ok(node) {
        bail!("node id {node:?} is not a plain name");
    }
    let mut body = crate::out::json_bytes(&Request::Pull { from: read_cursor(local, node) })?;
    body.push(b'\n');
    Ok(body)
}

/// Takes the node's answer to a pull. The cursor moves only after the results are appended. An answer to an older
/// request moves it back, and the next pull then re-offers events this journal already has, which dedupe.
pub fn take_pull_answer(local: &Journal, node: &str, answer: &[u8]) -> Result<PullOutcome> {
    if !target_ok(node) {
        bail!("node id {node:?} is not a plain name");
    }
    let resp = String::from_utf8_lossy(answer).to_string();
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
    let pulled = accept_pull(local, &lines, node)?;
    write_cursor(local, node, next)?;
    Ok(pulled)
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

    /// What a message carrier does on the node: hand the request's bytes to `serve`, send back what it wrote.
    fn carried(w: &World, request: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        serve(&Journal::open(w.orthrus.dir()).unwrap(), &ServeCfg { node: "orthrus".into(), allow_secrets: true }, &mut &request[..], &mut out).unwrap();
        out
    }

    #[test]
    fn the_halves_of_a_pass_work_apart_and_a_repeated_answer_changes_nothing() {
        let w = world();
        let on = queue(&w.phobos, spec("for orthrus", "echo on-orthrus", Some("orthrus"))).unwrap();
        queue(&w.phobos, spec("stays", "echo stays", None)).unwrap();
        let push = push_request(&w.phobos, "orthrus").unwrap();
        assert_eq!(push.events, 2, "the job and its initial Waiting state");
        let answer = carried(&w, &push.body);
        assert_eq!(take_push_answer("orthrus", &answer).unwrap(), (2, vec![]));
        assert_eq!(Snapshot::from_events(&w.orthrus.load().unwrap()).jobs.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(), vec![on.id.as_str()]);
        // the same request carried twice: the node takes nothing new
        assert_eq!(take_push_answer("orthrus", &carried(&w, &push.body)).unwrap().0, 0);

        let pull = pull_request(&w.phobos, "orthrus").unwrap();
        let answer = carried(&w, &pull);
        let before = w.phobos.load().unwrap().len();
        let first = take_pull_answer(&w.phobos, "orthrus", &answer).unwrap();
        let after = w.phobos.load().unwrap().len();
        assert_eq!(after - before, first.added.len());
        let again = take_pull_answer(&w.phobos, "orthrus", &answer).unwrap();
        assert_eq!((again.added.len(), w.phobos.load().unwrap().len()), (0, after), "a repeated answer adds nothing");

        // an answer that is not the node's, or a refusal, takes nothing and says so
        assert!(take_push_answer("orthrus", b"").unwrap_err().to_string().contains("nothing"));
        assert!(take_push_answer("orthrus", br#"{"ok":false,"error":"no"}"#).unwrap_err().to_string().contains("refused the push"));
        assert!(take_pull_answer(&w.phobos, "orthrus", b"").unwrap_err().to_string().contains("no cursor"));
        assert!(push_request(&w.phobos, "a b").is_err() && pull_request(&w.phobos, "a b").is_err());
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
        assert!(far.job(&stay.id).is_none() && far.job(&any.id).is_none(), "`None` is never pushed, and `anywhere` only to the node the chooser picks (none is known here)");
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
        let sneaky: Vec<Line> = ev.iter().filter(|e| matches!(e, Event::JobQueued { job, .. } if job.id == other.id)).map(|e| Line::Event { event: e.clone() }).chain(std::iter::once(Line::Event { event: Event::StateSet { at: "t".into(), target: ok.id.clone(), state: State::Done, by: "x".into(), reason: "done".into() } })).collect();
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
        let run = Run { id: "abcdefabcdef".into(), job: job_id.into(), name: String::new(), started_at: "2026-11-07T10:00:00Z".into(), ended_at: "2026-11-07T10:00:05Z".into(), exit: Some(if ok { 0 } else { 3 }), signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: "e".into(), output_digest: w.orthrus.put_blob(b"{\"stream\":\"out\",\"line\":\"hi\"}\n").unwrap(), output_bytes: 30, approval: Some("ap1".into()), summary: "exit 0; 1 lines of output".into(), dry: false, started_by: None };
        let rep = crate::report::build_report(&run.id, &crate::report::Timing { wall_s: 5.0, lines: 1, ..Default::default() }, None, None);
        let mut rep = rep;
        rep.node = "orthrus".into();
        w.orthrus.append(&Event::ApprovalConsumed { at: "2026-11-07T10:00:00Z".into(), approval: "ap1".into(), job: job_id.into(), intent: None }).unwrap();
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
        let refusal = Run { id: "111111111111".into(), job: job.id.clone(), name: job.name.clone(), started_at: now.clone(), ended_at: now.clone(), exit: None, signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: String::new(), output_digest: crate::digest::sha256_hex(b""), output_bytes: 0, approval: None, summary: "refused: NOT-APPROVED: nothing signed for this job; approve it first".into(), dry: false, started_by: None };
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
        let run = Run { id: "abcdefabcdef".into(), job: "ffffffffffff".into(), name: String::new(), started_at: "t".into(), ended_at: "t".into(), exit: Some(0), signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: "e".into(), output_digest: sha256_hex(log), output_bytes: log.len() as u64, approval: None, summary: "exit 0".into(), dry: false, started_by: None };
        let o = accept_pull(&w.phobos, &[blob(b"more filler"), blob(log), Line::Event { event: Event::RunRecorded { at: "t".into(), run } }], "orthrus").unwrap();
        assert!(o.added.is_empty() && o.rejected.len() == 1, "{:?}", o.rejected);
        assert_eq!(stored(&w.phobos), before, "a node cannot fill the control plane's blob store");
    }

    // ---- dispatch: an `anywhere` job goes to the node the chooser picked, and runs there once -------------------

    use crate::place::NodeKind;

    /// A control plane and three fake nodes, each a journal in a temp dir with its own chitin, behind `serve`.
    struct Fleet {
        t: tempfile::TempDir,
        home: Journal,
    }
    impl Fleet {
        fn node(&self, id: &str) -> Journal {
            Journal::open(self.t.path().join(id)).unwrap()
        }
        fn to(&self, id: &str) -> Local {
            Local { far: self.node(id), cfg: ServeCfg { node: id.into(), allow_secrets: true }, tamper: false }
        }
        fn chitin(&self, id: &str) -> PathBuf {
            let d = self.t.path().join(format!("{id}-chitin"));
            std::fs::create_dir_all(&d).unwrap();
            d
        }
        /// Bobby's one signature, as chitin keeps it, copied to `node`'s chitin.
        fn sign_on(&self, node: &str, job: &crate::model::Job, approval: &str) {
            let v = serde_json::json!({"id": approval, "as": "bobby", "to": job.asker, "text": crate::approval::intent_text(job), "signed": {"at": crate::clock::iso(crate::clock::now_secs()), "verifier": "external-signer"}, "delivery": {"outcome": "written"}, "closed": null});
            std::fs::write(self.chitin(node).join(format!("{approval}.json")), v.to_string()).unwrap();
        }
        fn run_on(&self, node: &str, j: &Journal, id: &str) -> Result<crate::ops::RunResult> {
            let ctx = crate::ops::RunCtx { home: self.t.path().to_str().unwrap().into(), caller_env: [("HOME".to_string(), self.t.path().to_str().unwrap().to_string()), ("USER".to_string(), "u".to_string())].into(), inputs: BTreeMap::new(), chitin_jobs_dir: self.chitin(node), interpreter: "/bin/sh".into(), report: false, node_id: node.into(), runs_dir: self.t.path().join("runs"), starter: crate::model::Starter { uid: crate::approval::own_uid(), terminal: Some("/dev/ttys009".into()), serve: None }, secret_source: Box::new(crate::secrets::tests::Fake(BTreeMap::new())), apply: true, run_id: None, policy: None };
            crate::ops::run_job(j, id, &ctx, &mut |_, _| {})
        }
    }
    fn seen(id: &str, kind: NodeKind) -> Event {
        Event::NodeSeen { at: "2026-12-10T10:00:00Z".into(), node: crate::report::Node { id: id.into(), os: "linux".into(), os_version: "1".into(), arch: "x86_64".into(), mem_gb: 16, tags: vec![], has_gui_session: false, capabilities: vec![], last_seen: "t".into(), online: true, kind: Some(kind) } }
    }
    /// The control plane knows phobos, planar-1 and exe-1; each node has announced itself in its own journal.
    fn fleet() -> Fleet {
        let t = tempfile::tempdir().unwrap();
        let home = Journal::open(t.path().join("home")).unwrap();
        let f = Fleet { home, t };
        for (id, k) in [("phobos", NodeKind::Phobos), ("planar-1", NodeKind::Planar), ("exe-1", NodeKind::Exe)] {
            f.home.append(&seen(id, k)).unwrap();
            f.node(id).append(&seen(id, k)).unwrap();
        }
        f
    }
    fn anywhere(f: &Fleet, title: &str, work: &[&str]) -> crate::model::Job {
        let mut s = spec(title, &format!("echo {title}"), Some("anywhere"));
        s.requires = Some(crate::model::Requires { work: work.iter().map(|w| w.to_string()).collect(), ..Default::default() });
        queue(&f.home, s).unwrap()
    }
    fn holds(j: &Journal, id: &str) -> bool {
        Snapshot::from_events(&j.load().unwrap()).job(id).is_some()
    }

    #[test]
    fn an_anywhere_job_goes_to_the_node_the_chooser_picked_and_runs_there_once() {
        let f = fleet();
        let job = anywhere(&f, "nix-work", &["nix"]);
        // the chooser passes over phobos (no nix work) and picks planar-1: a pass to exe-1 sends nothing
        let rep = sync_node(&f.home, "exe-1", &f.to("exe-1")).unwrap();
        assert!(rep.dispatched.is_empty() && rep.pushed_events == 0, "{rep:?}");
        assert!(Snapshot::from_events(&f.home.load().unwrap()).placement(&job.id).is_none(), "nothing is claimed until the picked node is reached");
        let rep = sync_node(&f.home, "planar-1", &f.to("planar-1")).unwrap();
        assert_eq!(rep.dispatched, vec![job.id.clone()]);
        assert_eq!((rep.push_accepted, rep.push_rejected.len()), (3, 0), "the job, its placement and its Waiting state: {rep:?}");
        let (node, why) = Snapshot::from_events(&f.home.load().unwrap()).placement(&job.id).map(|(n, w)| (n.to_string(), w.to_string())).unwrap();
        assert_eq!(node, "planar-1");
        assert!(why.starts_with("chosen: planar-1 (planar)") && why.contains("passed over phobos (a phobos node takes no nix work)"), "{why}");
        assert!(holds(&f.node("planar-1"), &job.id) && !holds(&f.node("exe-1"), &job.id) && !holds(&f.node("phobos"), &job.id), "it went to planar-1 only");
        assert_eq!(f.node("planar-1").get_blob(job.script_sha256.as_ref().unwrap()).unwrap(), b"echo nix-work");

        // Bobby signed once, for `anywhere`; the same signature is on both machines. The control plane refuses it and
        // uses nothing up: the job is planar-1's now.
        f.sign_on("planar-1", &job, "a00000000001");
        f.sign_on("home", &job, "a00000000001");
        let e = f.run_on("home", &f.home, &job.id).unwrap_err().to_string();
        assert!(e.contains("placed by the chooser on planar-1 and this node is home; it runs there, once"), "{e}");
        assert!(!f.home.used("a00000000001"));

        // it runs on planar-1, once
        let planar = f.node("planar-1");
        let r = f.run_on("planar-1", &planar, &job.id).unwrap();
        assert!(r.run.succeeded(), "{}", r.run.summary);
        assert!(planar.used("a00000000001"), "the single-use approval is used up where it ran");
        assert!(f.run_on("planar-1", &planar, &job.id).unwrap_err().to_string().contains("already done"));
        let reps = Snapshot::from_events(&planar.load().unwrap()).q_job_reports(&job.id, crate::fold::Page::first());
        assert_eq!(reps.len(), 1);
        assert!(reps[0].placement_reason.starts_with("dispatched: sync-node sent it to planar-1 only, and planar-1 re-ran the chooser over its own facts and picked itself when it took the job; chosen: planar-1 (planar)"), "the report says how it was placed and dispatched: {}", reps[0].placement_reason);

        // the result comes home; the job is never sent again, even when planar-1 goes offline and the chooser would
        // now pick exe-1, and a later placement on the record does not move it
        let back = sync_node(&f.home, "planar-1", &f.to("planar-1")).unwrap();
        assert!(back.pulled.rejected.is_empty() && back.pulled.finished_runs().len() == 1, "{:?}", back.pulled.rejected);
        let snap = Snapshot::from_events(&f.home.load().unwrap());
        assert_eq!(snap.state_of(&job.id), State::Done);
        assert_eq!(snap.q_job_reports(&job.id, crate::fold::Page::first())[0].node, "planar-1");
        let mut off = seen("planar-1", NodeKind::Planar);
        if let Event::NodeSeen { node, .. } = &mut off {
            node.online = false;
        }
        f.home.append(&off).unwrap();
        f.home.append(&Event::JobPlaced { at: "t".into(), job: job.id.clone(), node: "exe-1".into(), why: "a second pick".into(), uses_checked: true }).unwrap();
        assert_eq!(Snapshot::from_events(&f.home.load().unwrap()).placement(&job.id).map(|p| p.0), Some("planar-1"), "the first placement is the claim");
        let rep = sync_node(&f.home, "exe-1", &f.to("exe-1")).unwrap();
        assert!(rep.dispatched.is_empty() && rep.pushed_events == 0 && !holds(&f.node("exe-1"), &job.id), "{rep:?}");
        // the second try on planar-1 is on the record as a refusal; there was one execution across the fleet
        let runs = Snapshot::from_events(&f.home.load().unwrap()).q_job_runs(&job.id, crate::fold::Page::first());
        assert_eq!(runs.iter().filter(|r| !r.is_refusal()).count(), 1, "one run across the fleet: {runs:?}");
        assert!(runs.iter().filter(|r| r.is_refusal()).all(|r| r.summary.contains("already done")), "{runs:?}");

        // a job with no runs_on stays where it was queued; one signed for a node goes only there
        let stay = queue(&f.home, spec("stays", "echo stays", None)).unwrap();
        let signed = queue(&f.home, spec("for exe", "echo exe", Some("exe-1"))).unwrap();
        for n in ["phobos", "planar-1", "exe-1"] {
            assert!(sync_node(&f.home, n, &f.to(n)).unwrap().dispatched.is_empty());
            assert!(!holds(&f.node(n), &stay.id));
            assert_eq!(holds(&f.node(n), &signed.id), n == "exe-1");
        }
    }

    #[test]
    fn another_node_offered_a_dispatched_job_refuses_it() {
        let f = fleet();
        let job = anywhere(&f, "nix-work", &["nix"]);
        sync_node(&f.home, "planar-1", &f.to("planar-1")).unwrap();
        // planar-1's bundle, replayed to exe-1: the placement names planar-1, so exe-1 takes nothing
        let bundle = push_lines(&f.home, "planar-1").unwrap();
        let exe = f.node("exe-1");
        let o = accept_push(&exe, &bundle, "exe-1", true).unwrap();
        assert_eq!(o.accepted, 0, "{o:?}");
        assert!(o.rejected.iter().any(|r| r.contains(&format!("job {} was placed by the chooser on planar-1, not exe-1", job.id))), "{:?}", o.rejected);
        assert!(o.rejected.iter().any(|r| r.contains("does not travel to exe-1")), "{:?}", o.rejected);
        // without its placement, an anywhere job is refused
        let bare: Vec<Line> = bundle.iter().filter(|l| !matches!(l, Line::Event { event: Event::JobPlaced { .. } })).cloned().collect();
        let o = accept_push(&exe, &bare, "exe-1", true).unwrap();
        assert!(o.accepted == 0 && o.rejected.iter().any(|r| r.contains("came with no placement")), "{:?}", o.rejected);
        // a placement naming exe-1 that exe-1's own chooser disagrees with: exe-1 knows planar-1, which comes first
        exe.append(&seen("planar-1", NodeKind::Planar)).unwrap();
        let forged: Vec<Line> = bundle.iter().cloned().map(|l| match l {
            Line::Event { event: Event::JobPlaced { at, job, why, uses_checked, .. } } => Line::Event { event: Event::JobPlaced { at, job, node: "exe-1".into(), why, uses_checked } },
            other => other,
        }).collect();
        let o = accept_push(&exe, &forged, "exe-1", true).unwrap();
        assert!(o.accepted == 0 && o.rejected.iter().any(|r| r.contains("which refuses it: the chooser on exe-1 places it on planar-1, not here")), "{:?}", o.rejected);
        assert!(!holds(&exe, &job.id));
        // and a node holding a job the chooser placed elsewhere does not run it, and uses no signature
        exe.append(&Event::JobQueued { at: "t".into(), job: job.clone() }).unwrap();
        exe.append(&Event::JobPlaced { at: "t".into(), job: job.id.clone(), node: "planar-1".into(), why: "w".into(), uses_checked: true }).unwrap();
        f.sign_on("exe-1", &job, "a00000000002");
        let e = f.run_on("exe-1", &exe, &job.id).unwrap_err().to_string();
        assert!(e.contains("placed by the chooser on planar-1 and this node is exe-1"), "{e}");
        assert!(!exe.used("a00000000002"));
        // the node it was sent to takes the same bundle once; a re-send changes nothing
        let planar = f.node("planar-1");
        assert_eq!(accept_push(&planar, &bundle, "planar-1", true).unwrap().accepted, 0, "already taken by the sync above");
        assert_eq!(planar.load().unwrap().iter().filter(|e| matches!(e, Event::JobPlaced { .. })).count(), 1);
    }

    #[test]
    fn phobos_refuses_heavy_work_even_when_sent() {
        let f = fleet();
        let job = anywhere(&f, "a-build", &["build"]);
        // a control plane that wrongly placed it on phobos (the chooser would pick planar-1) and sends it there
        f.home.append(&Event::JobPlaced { at: "t".into(), job: job.id.clone(), node: "phobos".into(), why: "forced".into(), uses_checked: true }).unwrap();
        let rep = sync_node(&f.home, "phobos", &f.to("phobos")).unwrap();
        assert!(rep.dispatched.is_empty(), "already placed: {rep:?}");
        assert!(rep.push_rejected.iter().any(|r| r.contains(&format!("job {} was sent to phobos, which refuses it: the chooser on phobos does not pick it: no known node takes it: phobos (a phobos node takes no build work)", job.id))), "{:?}", rep.push_rejected);
        let phobos = f.node("phobos");
        assert!(!holds(&phobos, &job.id));
        // and if it is on phobos's record anyway, phobos does not run it and uses no signature
        phobos.append(&Event::JobQueued { at: "t".into(), job: job.clone() }).unwrap();
        phobos.append(&Event::JobPlaced { at: "t".into(), job: job.id.clone(), node: "phobos".into(), why: "forced".into(), uses_checked: true }).unwrap();
        phobos.put_blob(b"echo a-build").unwrap();
        f.sign_on("phobos", &job, "a00000000003");
        let e = f.run_on("phobos", &phobos, &job.id).unwrap_err().to_string();
        assert!(e.contains("cannot run on phobos: a phobos node takes no build work"), "{e}");
        assert!(!phobos.used("a00000000003"));
        // light work, by contrast, the chooser keeps at home on phobos: a pass to planar-1 sends it nowhere
        let light = anywhere(&f, "light", &[]);
        assert!(sync_node(&f.home, "planar-1", &f.to("planar-1")).unwrap().dispatched.is_empty());
        assert!(!holds(&f.node("planar-1"), &light.id));
    }

    // ---- one use per sign across nodes: the node that held a job is the only one that used its sign -------------

    /// The race itself: a start on the control plane is between using the sign and setting the job Running when a
    /// sync-node pass to planar-1 loads the record. Dispatch waits on the start lock, then sees the use and the open
    /// start, and places nothing; so across both nodes the sign is used once and the job is admitted once.
    #[test]
    fn a_start_inside_dispatchs_window_uses_the_sign_once_across_both_nodes() {
        let f = fleet();
        // The control plane announced itself, so it may run this work too; the chooser still picks planar-1 first.
        f.home.append(&seen("home", NodeKind::Exe)).unwrap();
        let job = anywhere(&f, "nix-work", &["nix"]);
        f.sign_on("home", &job, "a00000000004");
        f.sign_on("planar-1", &job, "a00000000004");
        // The start, as run_job makes it: lock, use the sign, record the use, register, set Running, unlock.
        let hold = crate::ops::start_lock(&f.home).unwrap();
        assert!(f.home.consume("a00000000004").unwrap());
        f.home.append(&Event::ApprovalConsumed { at: "t".into(), approval: "a00000000004".into(), job: job.id.clone(), intent: Some("a00000000004".into()) }).unwrap();
        // The sync-node pass starts inside the window, on its own handle to the record, as another process would.
        let (home_dir, planar_dir) = (f.t.path().join("home"), f.t.path().join("planar-1"));
        let pass = std::thread::spawn(move || {
            let home = Journal::open(&home_dir).unwrap();
            let to = Local { far: Journal::open(&planar_dir).unwrap(), cfg: ServeCfg { node: "planar-1".into(), allow_secrets: true }, tamper: false };
            sync_node(&home, "planar-1", &to).map(|r| r.dispatched)
        });
        // Long enough for a dispatch that does not wait to have loaded the record and placed the job.
        std::thread::sleep(std::time::Duration::from_millis(400));
        let start = crate::model::RunStart { id: "r00000000004".into(), job: job.id.clone(), name: job.name.clone(), command: String::new(), owner: "u".into(), dry: false, node: "home".into(), boundary: job.manifest.boundary, pid: std::process::id(), log: String::new(), started_at: "t".into() };
        f.home.append(&Event::RunStarted { at: "t".into(), start }).unwrap();
        f.home.append(&Event::StateSet { at: "t".into(), target: job.id.clone(), state: State::Running, by: "praxis".into(), reason: "run started".into() }).unwrap();
        drop(hold);
        let dispatched = pass.join().unwrap().unwrap();
        assert!(dispatched.is_empty(), "nothing placed after a use: {dispatched:?}");
        assert!(Snapshot::from_events(&f.home.load().unwrap()).placement(&job.id).is_none());
        let planar = f.node("planar-1");
        assert!(!holds(&planar, &job.id), "the job never reached planar-1");
        // One use, one admit: planar-1 cannot admit it, and the control plane does not admit it again.
        assert!(f.run_on("planar-1", &planar, &job.id).is_err());
        assert!(!planar.used("a00000000004"));
        let e = f.run_on("home", &f.home, &job.id).unwrap_err().to_string();
        assert!(e.contains("already running"), "{e}");
        let uses = Snapshot::from_events(&f.home.load().unwrap()).consumed.iter().filter(|u| u.job == job.id).count();
        assert_eq!(uses, 1);
    }

    /// A job left here is named in the report of the pass to the node it would have gone to, with why, and in no other.
    #[test]
    fn a_job_dispatch_leaves_here_is_in_the_sync_report_with_why() {
        let f = fleet();
        let used = anywhere(&f, "used", &["nix"]);
        let open = anywhere(&f, "open", &["nix"]);
        let sent = anywhere(&f, "sent", &["nix"]);
        f.home.append(&Event::ApprovalConsumed { at: "t".into(), approval: "a00000000008".into(), job: used.id.clone(), intent: Some("a00000000008".into()) }).unwrap();
        let start = crate::model::RunStart { id: "r00000000008".into(), job: open.id.clone(), name: open.name.clone(), command: String::new(), owner: "u".into(), dry: true, node: "home".into(), boundary: open.manifest.boundary, pid: std::process::id(), log: String::new(), started_at: "t".into() };
        f.home.append(&Event::RunStarted { at: "t".into(), start }).unwrap();
        assert!(sync_node(&f.home, "exe-1", &f.to("exe-1")).unwrap().kept.is_empty());
        let rep = sync_node(&f.home, "planar-1", &f.to("planar-1")).unwrap();
        assert_eq!(rep.dispatched, vec![sent.id.clone()]);
        assert_eq!(rep.kept, vec![format!("job {} is not sent to planar-1: a sign for it was already used", used.id), format!("job {} is not sent to planar-1: a run of it is still open", open.id)]);
    }

    /// A placement that does not carry the placing node's word that no sign was used where the job was held (one
    /// written before that word existed) leaves the use unknown on the node it names, and an unknown use is refused.
    #[test]
    fn a_placement_without_the_placing_nodes_word_leaves_the_use_unknown_and_is_refused() {
        let f = fleet();
        let job = anywhere(&f, "nix-work", &["nix"]);
        let planar = f.node("planar-1");
        planar.append(&Event::JobQueued { at: "t".into(), job: job.clone() }).unwrap();
        planar.append(&Event::JobPlaced { at: "t".into(), job: job.id.clone(), node: "planar-1".into(), why: "an old dispatch".into(), uses_checked: false }).unwrap();
        planar.put_blob(b"echo nix-work").unwrap();
        f.sign_on("planar-1", &job, "a00000000005");
        let e = f.run_on("planar-1", &planar, &job.id).unwrap_err().to_string();
        assert!(e.contains("use unknown") && e.contains(&job.id) && e.ends_with("Retire this job, queue it again and sign the new one"), "{e}");
        assert!(!planar.used("a00000000005"),"a refusal uses nothing up");
        // The word is written only when true, so an old placement's line, and its hash, are unchanged.
        let old = Event::JobPlaced { at: "t".into(), job: "j".into(), node: "n".into(), why: "w".into(), uses_checked: false };
        assert!(!serde_json::to_string(&old).unwrap().contains("uses_checked"));
    }

    /// A sign used where the job was held, before a placement that should not have happened: the use travels with
    /// the job, and the node it was placed on refuses that sign as a replay; a fresh sign still runs it, once.
    #[test]
    fn a_use_made_where_the_job_was_held_travels_with_it_and_that_sign_is_refused_there() {
        let f = fleet();
        let job = anywhere(&f, "nix-work", &["nix"]);
        f.home.append(&Event::ApprovalConsumed { at: "t".into(), approval: "a00000000006".into(), job: job.id.clone(), intent: Some("a00000000006".into()) }).unwrap();
        f.home.append(&Event::JobPlaced { at: "t".into(), job: job.id.clone(), node: "planar-1".into(), why: "placed in the window".into(), uses_checked: true }).unwrap();
        let rep = sync_node(&f.home, "planar-1", &f.to("planar-1")).unwrap();
        assert!(rep.push_rejected.is_empty(), "{:?}", rep.push_rejected);
        let planar = f.node("planar-1");
        assert!(Snapshot::from_events(&planar.load().unwrap()).consumed.iter().any(|u| u.approval == "a00000000006" && u.job == job.id),"the use came with the job");
        f.sign_on("planar-1", &job, "a00000000006");
        let e = f.run_on("planar-1", &planar, &job.id).unwrap_err().to_string();
        assert!(e.contains("REPLAY"), "{e}");
        assert!(!planar.used("a00000000006"));
        std::fs::remove_file(f.chitin("planar-1").join("a00000000006.json")).unwrap();
        f.sign_on("planar-1", &job, "a00000000007");
        assert!(f.run_on("planar-1", &planar, &job.id).unwrap().run.succeeded());
        assert!(planar.used("a00000000007"));
        // A use for a job not placed on the node does not travel to it.
        let other = anywhere(&f, "other", &["nix"]);
        let o = accept_push(&planar, &[Line::Event { event: Event::ApprovalConsumed { at: "t".into(), approval: "x".into(), job: other.id.clone(), intent: None } }], "planar-1", true).unwrap();
        assert!(o.accepted == 0 && o.rejected.iter().any(|r| r.contains("not placed on planar-1")), "{o:?}");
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
