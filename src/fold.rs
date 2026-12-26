//! Current state and the named queries, derived on read from the journal. Nothing here is stored:
//! a sitting's state is computed from its steps, so finishing one step can never clear the whole row.
use crate::journal::Event;
use crate::model::{Boundary, Job, Run, RunStart, RunState, ScriptImport, ScriptRetirement, Sitting, State};
use crate::report::{Assessment, ExecutionReport, Node};
use serde::Serialize;
use std::collections::HashMap;

/// facto caps a cypher result at 100 rows; the local queries page the same way so both agree.
pub const MAX_PAGE: usize = 100;

#[derive(Clone, Copy, Debug)]
pub struct Page {
    pub skip: usize,
    pub limit: usize,
}
impl Page {
    pub fn first() -> Page {
        Page { skip: 0, limit: MAX_PAGE }
    }
    /// `pub(crate)` so `ops::runs` can page the combined Praxis-and-legacy run list the same way `q_runs` pages
    /// Praxis's own.
    pub(crate) fn apply<T>(self, v: Vec<T>) -> Vec<T> {
        v.into_iter().skip(self.skip).take(self.limit.min(MAX_PAGE)).collect()
    }
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct Row {
    pub id: String,
    /// "job" or "sitting"
    pub what: &'static str,
    pub title: String,
    pub why: String,
    pub asker: String,
    pub state: State,
    /// The loosest boundary among the pieces still to run: the review must show the worst case.
    pub boundary: Boundary,
    /// Opens the review in the app. Never runs anything.
    pub link: String,
    pub created_at: String,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct StepRow {
    pub ord: u32,
    pub job: String,
    pub title: String,
    pub hands: bool,
    pub state: State,
    pub link: String,
}

/// One run in the run list (`praxis runs`): its registration, and its end if it has one.
#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct RunRow {
    /// The job's name, else its id.
    pub name: String,
    pub id: String,
    pub job: String,
    pub state: RunState,
    pub dry: bool,
    /// Where it runs or ran: the node (empty when unknown) and the boundary there.
    pub node: String,
    pub boundary: Boundary,
    pub owner: String,
    pub pid: Option<u32>,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub exit: Option<i32>,
    pub log: String,
    /// Filled by `ops::runs`: the newest line of output, or what its end says.
    pub last_line: String,
    /// `"start-run"` for a legacy start-run.sh/job-name.sh record (`live::legacy_rows`); empty (left out of
    /// the JSON) for a run of Praxis's own, so an old record and every existing consumer digest as before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
}

/// One use of a sign, as its `ApprovalConsumed` fact says it: when, the run's record of the approval, the job, and the
/// sign it used (None on a fact written before uses named their sign).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Consumed {
    pub at: String,
    pub approval: String,
    pub job: String,
    pub intent: Option<String>,
}

#[derive(Default)]
pub struct Snapshot {
    pub jobs: Vec<Job>,
    pub sittings: Vec<Sitting>,
    state: HashMap<String, (State, String, String, String)>,
    pub runs: Vec<Run>,
    /// Every use of a sign the record holds, from this node and synced from others (`Event::ApprovalConsumed`).
    pub consumed: Vec<Consumed>,
    /// Latest fact per node id.
    pub nodes: Vec<Node>,
    /// (recorded at, report)
    pub reports: Vec<(String, ExecutionReport)>,
    /// job id -> (node, why): the first `JobPlaced` per job. Later ones never move it.
    placements: HashMap<String, (String, String)>,
    /// Jobs whose counting placement says the node that held it had used no sign for it (`JobPlaced::uses_checked`).
    placements_checked: std::collections::HashSet<String>,
    /// Every run's registration as it started, oldest first (`Event::RunStarted`).
    pub starts: Vec<RunStart>,
    /// Scripts that became jobs, oldest first, and the ones retired after their job's first real run.
    pub imports: Vec<ScriptImport>,
    pub retired_scripts: Vec<ScriptRetirement>,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct Misfit {
    pub job_kind: String,
    pub node: String,
    pub reports: usize,
    pub non_fit: usize,
    /// assessment -> count, misfits only
    pub by_assessment: std::collections::BTreeMap<String, usize>,
}

pub fn job_link(id: &str) -> String {
    format!("praxis://job/{id}")
}
pub fn sitting_link(id: &str) -> String {
    format!("praxis://sitting/{id}")
}

impl Snapshot {
    pub fn from_events(events: &[Event]) -> Snapshot {
        let mut s = Snapshot::default();
        for e in events {
            match e {
                Event::JobQueued { job, .. } => {
                    if !s.jobs.iter().any(|j| j.id == job.id) {
                        s.jobs.push(job.clone());
                    }
                }
                Event::SittingQueued { sitting, .. } => {
                    if !s.sittings.iter().any(|x| x.id == sitting.id) {
                        s.sittings.push(sitting.clone());
                    }
                }
                Event::StateSet { at, target, state, by, reason } => {
                    s.state.insert(target.clone(), (*state, at.clone(), by.clone(), reason.clone()));
                }
                Event::RunRecorded { run, .. } => s.runs.push(run.clone()),
                Event::ApprovalConsumed { at, approval, job, intent } => s.consumed.push(Consumed { at: at.clone(), approval: approval.clone(), job: job.clone(), intent: intent.clone() }),
                Event::NodeSeen { node, .. } => {
                    s.nodes.retain(|n| n.id != node.id);
                    s.nodes.push(node.clone());
                }
                Event::ReportRecorded { at, report } => s.reports.push((at.clone(), report.clone())),
                Event::JobPlaced { job, node, why, uses_checked, .. } => {
                    if !s.placements.contains_key(job) {
                        s.placements.insert(job.clone(), (node.clone(), why.clone()));
                        if *uses_checked {
                            s.placements_checked.insert(job.clone());
                        }
                    }
                }
                Event::RunStarted { start, .. } => s.starts.push(start.clone()),
                Event::ScriptImported { import, .. } => s.imports.push(import.clone()),
                Event::ScriptRetired { retirement, .. } => s.retired_scripts.push(retirement.clone()),
            }
        }
        s
    }

    /// The node the chooser placed an `anywhere` job on, and why; None until sync-node dispatches it.
    pub fn placement(&self, job: &str) -> Option<(&str, &str)> {
        self.placements.get(job).map(|(n, w)| (n.as_str(), w.as_str()))
    }

    /// Whether the placement that counts for `job` says no sign for it was used, and none of its runs was open, on
    /// the node that held it when it was placed.
    pub fn placement_uses_checked(&self, job: &str) -> bool {
        self.placements_checked.contains(job)
    }

    /// The jobs that belong to `node`: signed for it, or signed `anywhere` and placed on it by the chooser.
    pub fn placed_on(&self, node: &str) -> std::collections::BTreeSet<String> {
        self.jobs
            .iter()
            .filter(|j| match j.manifest.runs_on.as_deref() {
                Some("anywhere") => self.placement(&j.id).map_or(false, |(n, _)| n == node),
                r => r == Some(node),
            })
            .map(|j| j.id.clone())
            .collect()
    }

    pub fn job(&self, id: &str) -> Option<&Job> {
        self.jobs.iter().find(|j| j.id == id)
    }
    /// The script run `id` retired, if it retired one (`import::retire_scripts`).
    pub fn script_retired_by(&self, run: &str) -> Option<&ScriptRetirement> {
        self.retired_scripts.iter().find(|r| r.run == run)
    }
    /// The recorded end of run `id`, if it has one.
    pub fn run_end(&self, id: &str) -> Option<&Run> {
        self.runs.iter().find(|r| r.id == id)
    }
    /// Runs that started and have no end on the record: running, or gone without a word (`ops::mark_stale`).
    pub fn open_starts(&self) -> Vec<&RunStart> {
        self.starts.iter().filter(|s| self.run_end(&s.id).is_none()).collect()
    }
    pub fn sitting(&self, id: &str) -> Option<&Sitting> {
        self.sittings.iter().find(|s| s.id == id)
    }

    /// Open jobs hold their name: waiting, awaiting hands, running, or failed (a failed job can run again).
    pub fn is_open(&self, id: &str) -> bool {
        matches!(self.state_of(id), State::Waiting | State::AwaitingHands | State::Running | State::Failed)
    }
    /// The open jobs declared under a name, in queue order. More than one is a duplicate the run gate refuses.
    pub fn open_named(&self, name: &str) -> Vec<&Job> {
        self.jobs.iter().filter(|j| !name.is_empty() && j.name == name && self.is_open(&j.id)).collect()
    }
    /// What a name means on the command line: its open job, else its latest version.
    pub fn job_named(&self, name: &str) -> Option<&Job> {
        self.open_named(name).into_iter().last().or_else(|| self.jobs.iter().rev().find(|j| !name.is_empty() && j.name == name))
    }
    /// The latest run recorded under a name, whichever version of the job made it.
    pub fn latest_run_named(&self, name: &str) -> Option<&Run> {
        self.runs.iter().rev().find(|r| !name.is_empty() && r.name == name)
    }

    /// Latest state fact for a job; a queued job with none is waiting.
    pub fn state_of(&self, id: &str) -> State {
        self.state.get(id).map(|s| s.0).unwrap_or(State::Waiting)
    }
    /// (at, by, reason) of the latest state fact, for tombstones.
    pub fn state_note(&self, id: &str) -> Option<(&str, &str, &str)> {
        self.state.get(id).map(|s| (s.1.as_str(), s.2.as_str(), s.3.as_str()))
    }

    pub fn steps(&self, sitting: &str) -> Vec<&Job> {
        let mut v: Vec<&Job> = self.jobs.iter().filter(|j| j.sitting.as_ref().map_or(false, |r| r.id == sitting)).collect();
        v.sort_by_key(|j| j.sitting.as_ref().map(|r| r.ord));
        v
    }

    /// Derived from the steps; a retired sitting is one whose id was retired, or whose steps all are.
    pub fn sitting_state(&self, id: &str) -> State {
        if let Some((State::Retired, ..)) = self.state.get(id) {
            return State::Retired;
        }
        let st: Vec<State> = self.steps(id).iter().map(|j| self.state_of(&j.id)).filter(|s| *s != State::Retired).collect();
        if st.is_empty() {
            return State::Retired;
        }
        if st.contains(&State::Failed) {
            State::Failed
        } else if st.iter().all(|s| *s == State::Done) {
            State::Done
        } else if st.contains(&State::Running) {
            State::Running
        } else if st.contains(&State::AwaitingHands) {
            State::AwaitingHands
        } else {
            State::Waiting
        }
    }

    fn loosest(&self, jobs: &[&Job]) -> Boundary {
        jobs.iter().filter(|j| !matches!(self.state_of(&j.id), State::Done | State::Retired)).map(|j| j.manifest.boundary).min().unwrap_or(Boundary::Remote)
    }

    fn rows(&self, want: impl Fn(State) -> bool) -> Vec<Row> {
        let mut out = vec![];
        for j in self.jobs.iter().filter(|j| j.sitting.is_none()) {
            let st = self.state_of(&j.id);
            if want(st) {
                out.push(Row { id: j.id.clone(), what: "job", title: j.title.clone(), why: j.why.clone(), asker: j.asker.clone(), state: st, boundary: j.manifest.boundary, link: job_link(&j.id), created_at: j.created_at.clone() });
            }
        }
        for s in &self.sittings {
            let st = self.sitting_state(&s.id);
            if want(st) {
                let steps = self.steps(&s.id);
                let why = steps.first().map(|j| j.why.clone()).unwrap_or_default();
                out.push(Row { id: s.id.clone(), what: "sitting", title: s.title.clone(), why, asker: s.asker.clone(), state: st, boundary: self.loosest(&steps), link: sitting_link(&s.id), created_at: s.created_at.clone() });
            }
        }
        out.sort_by(|a, b| (&a.created_at, &a.id).cmp(&(&b.created_at, &b.id)));
        out
    }

    // ---- the named queries (queries/README.md asks facto the same questions in cypher) ---------------------------------

    /// praxis.waiting: jobs and sittings still to do. Retired never appear, so a regenerated page has no dead links.
    pub fn q_waiting(&self, page: Page) -> Vec<Row> {
        page.apply(self.rows(|s| matches!(s, State::Waiting | State::Running | State::AwaitingHands)))
    }

    /// praxis.awaiting-you: steps (and standalone jobs) paused for Bobby's hands.
    pub fn q_awaiting_you(&self, page: Page) -> Vec<StepRow> {
        let mut v: Vec<StepRow> = self
            .jobs
            .iter()
            .filter(|j| self.state_of(&j.id) == State::AwaitingHands)
            .map(|j| StepRow { ord: j.sitting.as_ref().map_or(0, |r| r.ord), job: j.id.clone(), title: j.title.clone(), hands: j.hands.is_some(), state: State::AwaitingHands, link: job_link(&j.id) })
            .collect();
        v.sort_by(|a, b| (&a.job).cmp(&b.job));
        page.apply(v)
    }

    /// praxis.sitting-steps: the steps of one sitting with each one's latest state (retired steps included, marked).
    pub fn q_sitting_steps(&self, sitting: &str, page: Page) -> Vec<StepRow> {
        page.apply(
            self.steps(sitting)
                .into_iter()
                .map(|j| StepRow { ord: j.sitting.as_ref().map_or(0, |r| r.ord), job: j.id.clone(), title: j.title.clone(), hands: j.hands.is_some(), state: self.state_of(&j.id), link: job_link(&j.id) })
                .collect(),
        )
    }

    /// praxis.job-runs: run history, oldest first.
    pub fn q_job_runs(&self, job: &str, page: Page) -> Vec<Run> {
        page.apply(self.runs.iter().filter(|r| r.job == job).cloned().collect())
    }

    /// praxis runs: every run, newest first. Each registered start with its end if it has one, and each recorded
    /// run without a start (from before runs were registered, or pulled from a node); refusals are left out.
    pub fn q_runs(&self, page: Page) -> Vec<RunRow> {
        page.apply(self.run_rows())
    }

    /// How many runs the whole run list has (`q_runs` gives one page of it).
    pub fn run_count(&self) -> usize {
        self.run_rows().len()
    }

    /// One run's row in the run list, by run id.
    pub fn run_row(&self, id: &str) -> Option<RunRow> {
        self.run_rows().into_iter().find(|r| r.id == id)
    }

    /// Every row of Praxis's own runs, newest first, with no `Page` cap: `ops::runs` merges these with the
    /// legacy start-run.sh rows (`live::legacy_rows`) before it pages the combined list.
    pub(crate) fn all_run_rows(&self) -> Vec<RunRow> {
        self.run_rows()
    }

    fn run_rows(&self) -> Vec<RunRow> {
        let label = |job: &str, name: &str| if name.is_empty() { job.to_string() } else { name.to_string() };
        let mut rows: Vec<RunRow> = self
            .runs
            .iter()
            .filter(|r| !r.is_refusal() && !self.starts.iter().any(|s| s.id == r.id))
            .map(|r| RunRow {
                name: label(&r.job, &r.name),
                id: r.id.clone(),
                job: r.job.clone(),
                state: r.end_state(),
                dry: r.dry,
                node: self.reports.iter().rev().find(|(_, x)| x.run == r.id).map(|(_, x)| x.node.clone()).unwrap_or_default(),
                boundary: r.boundary_used,
                owner: String::new(),
                pid: None,
                started_at: r.started_at.clone(),
                ended_at: Some(r.ended_at.clone()),
                exit: r.exit,
                log: String::new(),
                last_line: String::new(),
                source: String::new(),
            })
            .collect();
        for s in &self.starts {
            let end = self.run_end(&s.id);
            rows.push(RunRow {
                name: label(&s.job, &s.name),
                id: s.id.clone(),
                job: s.job.clone(),
                state: end.map_or(RunState::Running, Run::end_state),
                dry: s.dry,
                node: s.node.clone(),
                boundary: s.boundary,
                owner: s.owner.clone(),
                pid: Some(s.pid),
                started_at: s.started_at.clone(),
                ended_at: end.map(|r| r.ended_at.clone()),
                exit: end.and_then(|r| r.exit),
                log: s.log.clone(),
                last_line: String::new(),
                source: String::new(),
            });
        }
        // Newest first; runs started in the same second keep the journal's order, newest first.
        rows.reverse();
        rows.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        rows
    }

    /// praxis.nodes: the latest fact per node, by id.
    pub fn q_nodes(&self, page: Page) -> Vec<Node> {
        let mut v = self.nodes.clone();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        page.apply(v)
    }

    /// praxis.job-reports: execution reports of one job's runs, oldest first.
    pub fn q_job_reports(&self, job: &str, page: Page) -> Vec<ExecutionReport> {
        page.apply(self.reports.iter().filter(|(_, r)| self.runs.iter().any(|x| x.id == r.run && x.job == job)).map(|(_, r)| r.clone()).collect())
    }

    /// placement.misfits: since `since`, per (job kind, node) the reports that were not `fit` (unknown is
    /// "not measured", not a misfit). Derived on read; groups with no misfit are left out.
    pub fn q_misfits(&self, since: &str, page: Page) -> Vec<Misfit> {
        let mut groups: std::collections::BTreeMap<(String, String), Misfit> = Default::default();
        for (_, r) in self.reports.iter().filter(|(at, _)| at.as_str() >= since) {
            let Some(job) = self.runs.iter().find(|x| x.id == r.run).and_then(|x| self.job(&x.job)) else { continue };
            let g = groups.entry((job.kind.clone(), r.node.clone())).or_insert_with(|| Misfit { job_kind: job.kind.clone(), node: r.node.clone(), reports: 0, non_fit: 0, by_assessment: Default::default() });
            g.reports += 1;
            if !matches!(r.assessment, Assessment::Fit | Assessment::Unknown) {
                g.non_fit += 1;
                *g.by_assessment.entry(r.assessment.as_str().to_string()).or_insert(0) += 1;
            }
        }
        let mut v: Vec<Misfit> = groups.into_values().filter(|g| g.non_fit > 0).collect();
        v.sort_by(|a, b| b.non_fit.cmp(&a.non_fit).then(a.job_kind.cmp(&b.job_kind)).then(a.node.cmp(&b.node)));
        page.apply(v)
    }

    /// praxis.recent-done: done or failed since `since` (ISO strings compare in time order).
    pub fn q_recent_done(&self, since: &str, page: Page) -> Vec<Row> {
        let mut v: Vec<Row> = self
            .jobs
            .iter()
            .filter(|j| j.sitting.is_none())
            .filter_map(|j| {
                let st = self.state_of(&j.id);
                let (at, ..) = self.state_note(&j.id)?;
                (matches!(st, State::Done | State::Failed) && at >= since).then(|| Row { id: j.id.clone(), what: "job", title: j.title.clone(), why: j.why.clone(), asker: j.asker.clone(), state: st, boundary: j.manifest.boundary, link: job_link(&j.id), created_at: j.created_at.clone() })
            })
            .collect();
        v.sort_by(|a, b| (&a.created_at, &a.id).cmp(&(&b.created_at, &b.id)));
        page.apply(v)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::model::{Manifest, SittingRef};
    use std::collections::BTreeMap;

    pub fn manifest(b: Boundary) -> Manifest {
        Manifest { boundary: b, reason: Some("test".into()), flake: None, path: vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin".into()], vars: BTreeMap::new(), network: false, mounts: vec![], secrets: vec![], inputs: vec![], effect: "e".into(), undo: Some("u".into()), undo_script_sha256: None, timeout_secs: 10, target: None, requires: None, data: None, runs_on: None, dry_mode: false, args: vec![], agent: false, start_on_sign: None }
    }
    pub fn job(id: &str, at: &str, sitting: Option<(&str, u32)>, hands: bool) -> Job {
        Job { id: id.into(), title: format!("job {id}"), why: "w".into(), asker: "seat-a".into(), kind: "claim".into(), created_at: at.into(), script_sha256: (!hands).then(|| "aa".repeat(32)), hands: hands.then(|| "approve on keeper".into()), manifest: manifest(Boundary::None), sitting: sitting.map(|(i, o)| SittingRef { id: i.into(), ord: o }), supersedes: None, name: format!("job-{id}") }
    }
    fn queued(j: Job) -> Event {
        Event::JobQueued { at: j.created_at.clone(), job: j }
    }
    fn set(target: &str, state: State, at: &str) -> Event {
        Event::StateSet { at: at.into(), target: target.into(), state, by: "t".into(), reason: "r".into() }
    }
    fn sitting(id: &str) -> Event {
        Event::SittingQueued { at: "2026-11-07T10:00:00Z".into(), sitting: Sitting { id: id.into(), title: "claim ceremony".into(), asker: "seat-a".into(), created_at: "2026-11-07T10:00:00Z".into() } }
    }

    #[test]
    fn finishing_one_step_leaves_the_sitting_waiting() {
        // The 2026-11-07 failure: finishing one step cleared the row for the whole sitting.
        let mut ev = vec![sitting("s00000000001")];
        for (i, id) in ["a00000000001", "a00000000002", "a00000000003"].iter().enumerate() {
            ev.push(queued(job(id, "2026-11-07T10:00:00Z", Some(("s00000000001", i as u32)), i == 1)));
        }
        let q = |ev: &[Event]| Snapshot::from_events(ev).q_waiting(Page::first());
        assert_eq!(q(&ev).len(), 1);
        ev.push(set("a00000000001", State::Done, "2026-11-07T10:05:00Z"));
        let rows = q(&ev);
        assert_eq!(rows.len(), 1, "the sitting is still there");
        assert_eq!(rows[0].state, State::Waiting);
        assert_eq!(rows[0].link, "praxis://sitting/s00000000001");
        let steps = Snapshot::from_events(&ev).q_sitting_steps("s00000000001", Page::first());
        assert_eq!(steps.iter().map(|s| s.state).collect::<Vec<_>>(), vec![State::Done, State::Waiting, State::Waiting]);
        ev.push(set("a00000000002", State::Done, "t"));
        ev.push(set("a00000000003", State::Done, "t"));
        assert!(q(&ev).is_empty(), "only when every step is done does the sitting leave the waiting list");
        assert_eq!(Snapshot::from_events(&ev).sitting_state("s00000000001"), State::Done);
    }

    #[test]
    fn a_failed_step_fails_the_sitting_and_a_hands_step_pauses_it() {
        let mut ev = vec![sitting("s00000000001"), queued(job("a00000000001", "t", Some(("s00000000001", 0)), false)), queued(job("a00000000002", "t", Some(("s00000000001", 1)), true))];
        ev.push(set("a00000000001", State::Done, "t"));
        ev.push(set("a00000000002", State::AwaitingHands, "t"));
        let s = Snapshot::from_events(&ev);
        assert_eq!(s.sitting_state("s00000000001"), State::AwaitingHands);
        assert_eq!(s.q_awaiting_you(Page::first()).len(), 1);
        assert_eq!(s.q_awaiting_you(Page::first())[0].job, "a00000000002");
        ev.push(set("a00000000002", State::Failed, "t"));
        assert_eq!(Snapshot::from_events(&ev).sitting_state("s00000000001"), State::Failed);
    }

    #[test]
    fn retired_jobs_leave_every_list_but_keep_their_note() {
        let ev = vec![queued(job("a00000000001", "t1", None, false)), queued(job("a00000000002", "t2", None, false)), set("a00000000001", State::Retired, "2026-11-07T12:00:00Z")];
        let s = Snapshot::from_events(&ev);
        let rows = s.q_waiting(Page::first());
        assert_eq!(rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["a00000000002"]);
        assert!(!rows.iter().any(|r| r.link.contains("a00000000001")), "no dead link on a regenerated page");
        assert_eq!(s.state_of("a00000000001"), State::Retired);
        assert_eq!(s.state_note("a00000000001").unwrap().0, "2026-11-07T12:00:00Z", "the tombstone can say when");
        assert!(s.job("a00000000001").is_some(), "the job is still readable for the tombstone");
    }

    #[test]
    fn a_retired_step_does_not_hold_a_sitting_open() {
        let ev = vec![sitting("s00000000001"), queued(job("a00000000001", "t", Some(("s00000000001", 0)), false)), queued(job("a00000000002", "t", Some(("s00000000001", 1)), false)), set("a00000000001", State::Done, "t"), set("a00000000002", State::Retired, "t")];
        assert_eq!(Snapshot::from_events(&ev).sitting_state("s00000000001"), State::Done);
    }

    #[test]
    fn paging_returns_all_250_in_pages_of_100_never_a_silent_cap() {
        let ev: Vec<Event> = (0..250).map(|i| queued(job(&format!("{i:012x}"), &format!("2026-11-07T10:{:02}:{:02}Z", i / 60, i % 60), None, false))).collect();
        let s = Snapshot::from_events(&ev);
        let mut got = vec![];
        let mut skip = 0;
        loop {
            let p = s.q_waiting(Page { skip, limit: 100 });
            got.extend(p.iter().map(|r| r.id.clone()));
            if p.len() < 100 {
                break;
            }
            skip += 100;
        }
        assert_eq!(got.len(), 250);
        let mut dedup = got.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(dedup.len(), 250, "no row twice, none missing");
        assert_eq!(s.q_waiting(Page { skip: 0, limit: 10_000 }).len(), 100, "a request for more is still capped at 100, like facto");
    }

    #[test]
    fn the_sitting_row_shows_its_loosest_remaining_boundary() {
        let mut a = job("a00000000001", "t", Some(("s00000000001", 0)), false);
        a.manifest.boundary = Boundary::Sandbox;
        let mut b = job("a00000000002", "t", Some(("s00000000001", 1)), false);
        b.manifest.boundary = Boundary::Session;
        let ev = vec![sitting("s00000000001"), queued(a), queued(b)];
        assert_eq!(Snapshot::from_events(&ev).q_waiting(Page::first())[0].boundary, Boundary::Session);
    }

    fn run_of(id: &str, job: &str) -> Run {
        Run { id: id.into(), job: job.into(), name: String::new(), started_at: "t".into(), ended_at: "t".into(), exit: Some(0), signal: None, spawn_error: None, boundary_used: Boundary::None, env_digest: "e".into(), output_digest: "o".into(), output_bytes: 0, approval: None, summary: "s".into(), dry: false, started_by: None }
    }
    fn report_of(run: &str, node: &str, a: Assessment) -> ExecutionReport {
        ExecutionReport { run: run.into(), node: node.into(), placement_reason: "t".into(), queue_wait_s: None, start_to_first_output_s: None, wall_s: 1.0, cpu_s: None, peak_rss_mb: None, mem_limit_mb: None, mem_pressure_max: None, swap_out_mb: None, disk_free_min_gb: None, thermal_throttled: None, on_battery: None, events_per_s: None, longest_silent_gap_s: 0.0, bytes_in: None, bytes_out: None, transfer_s: None, rtt_ms_p50: None, loss_pct: None, sampled: true, assessment: a, assessment_reason: "r".into() }
    }

    #[test]
    fn misfits_group_by_job_kind_and_node_and_leave_out_fit_and_unknown() {
        let mut build = job("a00000000001", "t1", None, false);
        build.kind = "build".into();
        let claim1 = job("a00000000002", "t2", None, false);
        let claim2 = job("a00000000003", "t3", None, false);
        let mut ev = vec![queued(build), queued(claim1), queued(claim2)];
        let reports = [("r1", "a00000000001", "mbp", Assessment::UndersizedNode), ("r2", "a00000000001", "mbp", Assessment::UndersizedNode), ("r3", "a00000000001", "mbp", Assessment::Fit), ("r4", "a00000000002", "mbp", Assessment::Fit), ("r5", "a00000000003", "mbp", Assessment::Unknown), ("r6", "a00000000003", "mini", Assessment::IoBound)];
        for (run, job_id, node, a) in reports {
            ev.push(Event::RunRecorded { at: "2026-11-07T10:00:00Z".into(), run: run_of(run, job_id) });
            ev.push(Event::ReportRecorded { at: "2026-11-07T10:00:01Z".into(), report: report_of(run, node, a) });
        }
        ev.push(Event::ReportRecorded { at: "2026-10-01T00:00:00Z".into(), report: report_of("r1", "mbp", Assessment::NetworkBound) });
        let s = Snapshot::from_events(&ev);
        let m = s.q_misfits("2026-11-01T00:00:00Z", Page::first());
        assert_eq!(m.len(), 2, "{m:?}: (build, mbp) and (claim, mini); (claim, mbp) is all fit/unknown");
        assert_eq!((m[0].job_kind.as_str(), m[0].node.as_str(), m[0].reports, m[0].non_fit), ("build", "mbp", 3, 2));
        assert_eq!(m[0].by_assessment.get("undersized-node"), Some(&2));
        assert_eq!((m[1].job_kind.as_str(), m[1].node.as_str(), m[1].non_fit), ("claim", "mini", 1));
        assert_eq!(s.q_misfits("2026-09-01T00:00:00Z", Page::first())[0].non_fit, 3, "the older report counts when the window reaches it");
    }

    #[test]
    fn a_node_fact_replaces_the_previous_one_and_reports_belong_to_their_job() {
        let node = |seen: &str, online: bool| Node { id: "mbp".into(), os: "macos".into(), os_version: "13".into(), arch: "x86_64".into(), mem_gb: 16, tags: vec![], has_gui_session: false, capabilities: vec![], last_seen: seen.into(), online, kind: None };
        let ev = vec![Event::NodeSeen { at: "a".into(), node: node("a", true) }, Event::NodeSeen { at: "b".into(), node: node("b", false) }, queued(job("a00000000001", "t", None, false)), Event::RunRecorded { at: "t".into(), run: run_of("r1", "a00000000001") }, Event::ReportRecorded { at: "t".into(), report: report_of("r1", "mbp", Assessment::Fit) }];
        let s = Snapshot::from_events(&ev);
        assert_eq!(s.q_nodes(Page::first()).len(), 1);
        assert_eq!((s.q_nodes(Page::first())[0].last_seen.as_str(), s.q_nodes(Page::first())[0].online), ("b", false));
        assert_eq!(s.q_job_reports("a00000000001", Page::first()).len(), 1);
        assert!(s.q_job_reports("a00000000002", Page::first()).is_empty());
    }

    #[test]
    fn recent_done_lists_finished_work_since() {
        let ev = vec![queued(job("a00000000001", "t1", None, false)), set("a00000000001", State::Done, "2026-11-07T09:00:00Z"), queued(job("a00000000002", "t2", None, false)), set("a00000000002", State::Failed, "2026-11-07T11:00:00Z")];
        let s = Snapshot::from_events(&ev);
        assert_eq!(s.q_recent_done("2026-11-07T10:00:00Z", Page::first()).len(), 1);
        assert_eq!(s.q_recent_done("2026-11-07T00:00:00Z", Page::first()).len(), 2);
    }
}
