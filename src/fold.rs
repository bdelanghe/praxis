//! Current state and the named queries, derived on read from the journal. Nothing here is stored:
//! a sitting's state is computed from its steps, so finishing one step can never clear the whole row.
use crate::journal::Event;
use crate::model::{Boundary, Job, Run, Sitting, State};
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
    fn apply<T>(self, v: Vec<T>) -> Vec<T> {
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

#[derive(Default)]
pub struct Snapshot {
    pub jobs: Vec<Job>,
    pub sittings: Vec<Sitting>,
    state: HashMap<String, (State, String, String, String)>,
    pub runs: Vec<Run>,
    pub consumed: Vec<(String, String)>,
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
                Event::ApprovalConsumed { approval, job, .. } => s.consumed.push((approval.clone(), job.clone())),
            }
        }
        s
    }

    pub fn job(&self, id: &str) -> Option<&Job> {
        self.jobs.iter().find(|j| j.id == id)
    }
    pub fn sitting(&self, id: &str) -> Option<&Sitting> {
        self.sittings.iter().find(|s| s.id == id)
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

    // ---- the named queries (queries/*.cypher are the same questions for facto) ---------------------------------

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
        Manifest { boundary: b, reason: Some("test".into()), flake: None, path: vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin".into()], vars: BTreeMap::new(), network: false, mounts: vec![], secrets: vec![], inputs: vec![], effect: "e".into(), undo: Some("u".into()), undo_script_sha256: None, timeout_secs: 10, target: None }
    }
    pub fn job(id: &str, at: &str, sitting: Option<(&str, u32)>, hands: bool) -> Job {
        Job { id: id.into(), title: format!("job {id}"), why: "w".into(), asker: "seat-a".into(), kind: "claim".into(), created_at: at.into(), script_sha256: (!hands).then(|| "aa".repeat(32)), hands: hands.then(|| "approve on keeper".into()), manifest: manifest(Boundary::None), sitting: sitting.map(|(i, o)| SittingRef { id: i.into(), ord: o }), supersedes: None }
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

    #[test]
    fn recent_done_lists_finished_work_since() {
        let ev = vec![queued(job("a00000000001", "t1", None, false)), set("a00000000001", State::Done, "2026-11-07T09:00:00Z"), queued(job("a00000000002", "t2", None, false)), set("a00000000002", State::Failed, "2026-11-07T11:00:00Z")];
        let s = Snapshot::from_events(&ev);
        assert_eq!(s.q_recent_done("2026-11-07T10:00:00Z", Page::first()).len(), 1);
        assert_eq!(s.q_recent_done("2026-11-07T00:00:00Z", Page::first()).len(), 2);
    }
}
