//! Placement: which node a job runs on, and the limits a node keeps while it runs.
//!
//! A node says what kind of machine it is (`NodeKind`, on its `Node` fact); each kind has fixed limits. A job says what
//! heavy work it does (`requires.work`, signed with the rest of the manifest; kind `build` counts as `build` work).
//! - phobos, Bobby's always-on Mac, refuses build, compile, test, nix and large-clone work, runs everything at nice 10
//!   with `-j2`-style limits in the environment, and runs one heavy job at a time.
//! - orthrus (a Mac at home that builds natively) takes any work, one heavy job at a time.
//! - Planar (containers) and exe.dev (remote VMs) take any work and have no limits here.
//!
//! The chooser places a job signed `runs_on: anywhere`: the first known node, phobos then orthrus then Planar then exe.dev then
//! nodes of no kind, by id within a kind, that meets the job's requires and whose limits take its work. The choice is
//! scheduling only and is not signed: Bobby signed `anywhere`, and the limits only ever tighten what runs. A job signed
//! for one node, or for none (it stays where it was queued), is not moved; the node still enforces its own limits.
//!
//! Dispatch (`nodesync`): when sync-node reaches the node the chooser picks for a waiting `anywhere` job, it records
//! the pick (`JobPlaced`, the first one per job is the claim) and sends the job there and nowhere else. The receiving
//! node re-runs the chooser over its own facts (`picks_itself`) and refuses unless it picks itself; every other node,
//! the control plane included, refuses to run a job placed elsewhere (`check_here`). So it runs once, on that node.
use crate::fold::Snapshot;
use crate::model::{Job, Requires, State};
use crate::report::Node;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// Heavy work a job can declare in `requires.work`. Every one of them is heavy.
pub const WORK_KINDS: &[&str] = &["build", "compile", "test", "nix", "large-clone", "heavy"];

/// What kind of machine a node is. Ordered by the chooser's preference: free and at home first, paid VMs last.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    Phobos,
    Orthrus,
    Planar,
    Exe,
}

impl NodeKind {
    pub fn parse(s: &str) -> Option<NodeKind> {
        Some(match s {
            "phobos" => NodeKind::Phobos,
            "orthrus" => NodeKind::Orthrus,
            "planar" => NodeKind::Planar,
            "exe" | "exe.dev" => NodeKind::Exe,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::Phobos => "phobos",
            NodeKind::Orthrus => "orthrus",
            NodeKind::Planar => "planar",
            NodeKind::Exe => "exe",
        }
    }
    pub fn limits(self) -> Limits {
        match self {
            NodeKind::Phobos => Limits { refuses: &["build", "compile", "test", "nix", "large-clone"], nice: Some(10), jobs: Some(2), heavy_at_once: Some(1) },
            // A Mac at home that builds natively: it takes every work kind, one heavy job at a time.
            NodeKind::Orthrus => Limits { refuses: &[], nice: None, jobs: None, heavy_at_once: Some(1) },
            NodeKind::Planar | NodeKind::Exe => Limits::NONE,
        }
    }
}

/// A node kind's limits. They only tighten: refuse work, wait, lower priority, fewer parallel jobs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// Work kinds this node never runs.
    pub refuses: &'static [&'static str],
    /// Niceness every job's process runs at (set where `run` spawns it).
    pub nice: Option<i32>,
    /// Parallel jobs a build tool inside the job may use (`-j`), passed through the environment.
    pub jobs: Option<u32>,
    /// How many jobs that declare heavy work may run here at once.
    pub heavy_at_once: Option<usize>,
}

impl Limits {
    pub const NONE: Limits = Limits { refuses: &[], nice: None, jobs: None, heavy_at_once: None };

    /// The variables that carry the `-j` limit to make, cargo, nix and cmake. They override the manifest's.
    pub fn env(&self) -> Vec<(String, String)> {
        match self.jobs {
            Some(n) => vec![("MAKEFLAGS".into(), format!("-j{n}")), ("CARGO_BUILD_JOBS".into(), n.to_string()), ("NIX_BUILD_CORES".into(), n.to_string()), ("CMAKE_BUILD_PARALLEL_LEVEL".into(), n.to_string())],
            None => vec![],
        }
    }

    pub fn describe(&self) -> String {
        let mut v = vec![];
        if !self.refuses.is_empty() {
            v.push(format!("no {} work", self.refuses.join(", ")));
        }
        if let Some(n) = self.nice {
            v.push(format!("nice {n}"));
        }
        if let Some(n) = self.jobs {
            v.push(format!("-j{n}"));
        }
        if let Some(n) = self.heavy_at_once {
            v.push(format!("{n} heavy job at a time"));
        }
        if v.is_empty() { "none".into() } else { v.join(", ") }
    }
}

/// The heavy work a job declares; kind `build` is build work even when not declared.
pub fn work(job: &Job) -> Vec<String> {
    let mut w: Vec<String> = job.manifest.requires.as_ref().map(|r| r.work.clone()).unwrap_or_default();
    if job.kind == "build" && !w.iter().any(|x| x == "build") {
        w.push("build".into());
    }
    w
}

fn limits_of(node: &Node) -> Limits {
    node.kind.map_or(Limits::NONE, NodeKind::limits)
}

/// Every reason `node` cannot take `job`: unmet requires, and work its kind refuses.
pub fn fits(node: &Node, job: &Job) -> Result<(), Vec<String>> {
    let mut bad = node.satisfies(job.manifest.requires.as_ref().unwrap_or(&Requires::default())).err().unwrap_or_default();
    let l = limits_of(node);
    for w in work(job).iter().filter(|w| l.refuses.contains(&w.as_str())) {
        bad.push(format!("a {} node takes no {w} work", node.kind.map_or("", NodeKind::as_str)));
    }
    if node.kind.is_none() && !work(job).is_empty() {
        bad.push(format!("{} announced no kind, so its limits are unknown and it takes no heavy work (praxis node announce --kind)", node.id));
    }
    if bad.is_empty() { Ok(()) } else { Err(bad) }
}

/// The chooser: the first node, in preference order, that fits the job. Ok is (node id, why); Err says why none does.
pub fn choose(nodes: &[Node], job: &Job) -> Result<(String, String), String> {
    let mut order: Vec<&Node> = nodes.iter().collect();
    order.sort_by(|a, b| (a.kind.is_none(), a.kind, &a.id).cmp(&(b.kind.is_none(), b.kind, &b.id)));
    let mut passed = vec![];
    for n in order {
        match fits(n, job) {
            Ok(()) => {
                let over = if passed.is_empty() { String::new() } else { format!("; passed over {}", passed.join(", ")) };
                return Ok((n.id.clone(), format!("chosen: {} ({}), the first known node that meets the job's requires and limits{over}", n.id, n.kind.map_or("no kind", NodeKind::as_str))));
            }
            Err(why) => passed.push(format!("{} ({})", n.id, why.join("; "))),
        }
    }
    Err(if passed.is_empty() { "no node is known (praxis node announce)".into() } else { format!("no known node takes it: {}", passed.join(", ")) })
}

fn node<'a>(snap: &'a Snapshot, id: &str) -> Option<&'a Node> {
    snap.nodes.iter().find(|n| n.id == id)
}

/// The limits of the node with this id, from its announced kind; a node with no kind or no fact has none.
pub fn limits_here(snap: &Snapshot, here: &str) -> Limits {
    node(snap, here).map_or(Limits::NONE, limits_of)
}

/// The check a node makes before it takes an `anywhere` job sync-node sent it: it runs the chooser over its own facts
/// (with itself online, since it is the one checking) and takes the job only if the chooser picks it. A node that has
/// not announced itself cannot check, so it refuses. Its kind's limits are part of the chooser, so phobos refuses
/// heavy work here even when a control plane sent it.
pub fn picks_itself(snap: &Snapshot, job: &Job, here: &str) -> Result<(), String> {
    let mut nodes = snap.nodes.clone();
    match nodes.iter_mut().find(|n| n.id == here) {
        Some(me) => me.online = true,
        None => return Err(format!("{here} has not announced itself (praxis node announce), so it cannot check the choice")),
    }
    match choose(&nodes, job) {
        Ok((id, _)) if id == here => Ok(()),
        Ok((id, _)) => Err(format!("the chooser on {here} places it on {id}, not here")),
        Err(e) => Err(format!("the chooser on {here} does not pick it: {e}")),
    }
}

/// Can this node run the job? Checked before anything is consumed. An `anywhere` job the chooser placed on another
/// node runs there, never here: the placement is the claim that makes it run once across the fleet. Beyond that,
/// a node that has not announced itself is not checked, except that it takes no heavy work: its limits are unknown
/// (PRAXIS_NODE unset, or a node with no fact), and phobos's must hold wherever they cannot be read.
pub fn check_here(snap: &Snapshot, job: &Job, here: &str) -> Result<()> {
    if job.manifest.runs_on.as_deref() == Some("anywhere") {
        if let Some((there, _)) = snap.placement(&job.id).filter(|(n, _)| *n != here) {
            bail!("job {} was placed by the chooser on {there} and this node is {here}; it runs there, once", job.id);
        }
        // Placed here: take it only on the dispatch's word that no sign for it was used where it was held. Without
        // that word its use is unknown, and an unknown use is refused, never admitted.
        if snap.placement(&job.id).is_some() && !snap.placement_uses_checked(&job.id) {
            bail!("use unknown: job {} was placed on {here} without the placing node's word that no sign for it was used there; it is not run on an unknown use. Retire this job, queue it again and sign the new one", job.id);
        }
    }
    let Some(n) = node(snap, here) else {
        let w = work(job);
        if !w.is_empty() {
            bail!("job {} does {} work, and this node ({here}) has not announced itself, so its limits are unknown; set PRAXIS_NODE and run praxis node announce --kind, or run it where the limits are known", job.id, w.join(", "));
        }
        return Ok(());
    };
    let mut n = n.clone();
    n.online = true; // it is running this check
    if let Err(why) = fits(&n, job) {
        let elsewhere = match choose(&snap.nodes, job) {
            Ok((id, _)) => format!("; the chooser places it on {id}"),
            Err(e) => format!("; {e}"),
        };
        bail!("job {} cannot run on {here}: {}{elsewhere}", job.id, why.join("; "));
    }
    Ok(())
}

fn runs_here(snap: &Snapshot, job: &Job, here: &str) -> bool {
    match job.manifest.runs_on.as_deref() {
        None => true,
        Some("anywhere") => snap.placement(&job.id).map_or(true, |(n, _)| n == here),
        Some(n) => n == here,
    }
}

/// The heavy job already running here that makes this one wait, when the node runs a limited number at once.
pub fn heavy_running<'a>(snap: &'a Snapshot, job: &Job, here: &str) -> Option<&'a Job> {
    let max = limits_here(snap, here).heavy_at_once?;
    if work(job).is_empty() {
        return None;
    }
    let live: Vec<&Job> = snap.jobs.iter().filter(|o| o.id != job.id && !work(o).is_empty() && runs_here(snap, o, here) && snap.state_of(&o.id) == State::Running).collect();
    live.first().copied().filter(|_| live.len() >= max)
}

/// Why the job is on this node, for the execution report.
pub fn reason(snap: &Snapshot, job: &Job, here: &str) -> String {
    let m = &job.manifest;
    let how = match m.runs_on.as_deref() {
        None => format!("manual: the manifest names boundary {}{}; it runs where it was queued", m.boundary.as_str(), m.target.as_ref().map(|t| format!(" target {t}")).unwrap_or_default()),
        Some("anywhere") => match snap.placement(&job.id) {
            Some((n, why)) if n == here => format!("dispatched: sync-node sent it to {here} only, and {here} re-ran the chooser over its own facts and picked itself when it took the job; {why}"),
            _ => match choose(&snap.nodes, job) {
                Ok((id, why)) if id == here => why,
                Ok((id, _)) => format!("anywhere: ran on {here}, which meets its requires and limits; the chooser picks {id}"),
                Err(e) => format!("anywhere: ran on {here}; {e}"),
            },
        },
        Some(n) => format!("signed: runs_on {n}"),
    };
    let l = limits_here(snap, here);
    if l == Limits::NONE { how } else { format!("{how}; limits here: {}", l.describe()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::tests::job;
    use crate::journal::Event;

    fn n(id: &str, kind: Option<NodeKind>) -> Node {
        Node { id: id.into(), os: "linux".into(), os_version: "1".into(), arch: "x86_64".into(), mem_gb: 16, tags: vec![], has_gui_session: false, capabilities: vec![], last_seen: "t".into(), online: true, kind }
    }
    fn doing(id: &str, w: &[&str]) -> Job {
        let mut j = job(id, "2026-12-10T10:00:00Z", None, false);
        j.manifest.runs_on = Some("anywhere".into());
        j.manifest.requires = Some(Requires { work: w.iter().map(|s| s.to_string()).collect(), ..Default::default() });
        j
    }

    #[test]
    fn phobos_refuses_heavy_work_and_keeps_its_limits() {
        let l = NodeKind::Phobos.limits();
        assert_eq!((l.nice, l.jobs, l.heavy_at_once), (Some(10), Some(2), Some(1)));
        for w in ["build", "compile", "test", "nix", "large-clone"] {
            let e = fits(&n("phobos", Some(NodeKind::Phobos)), &doing("a00000000001", &[w])).unwrap_err();
            assert!(e[0].contains(&format!("no {w} work")), "{e:?}");
        }
        assert!(fits(&n("phobos", Some(NodeKind::Phobos)), &doing("a00000000001", &["heavy"])).is_ok(), "other heavy work runs, one at a time");
        assert!(fits(&n("phobos", Some(NodeKind::Phobos)), &doing("a00000000001", &[])).is_ok());
        let mut build = doing("a00000000002", &[]);
        build.kind = "build".into();
        assert!(fits(&n("phobos", Some(NodeKind::Phobos)), &build).is_err(), "kind build is build work");
        for k in [NodeKind::Planar, NodeKind::Exe] {
            assert_eq!(k.limits(), Limits::NONE);
            assert!(fits(&n("x", Some(k)), &doing("a00000000001", &["nix", "build"])).is_ok());
        }
        let env: Vec<String> = l.env().into_iter().map(|(k, v)| format!("{k}={v}")).collect();
        assert_eq!(env, ["MAKEFLAGS=-j2", "CARGO_BUILD_JOBS=2", "NIX_BUILD_CORES=2", "CMAKE_BUILD_PARALLEL_LEVEL=2"]);
        assert!(Limits::NONE.env().is_empty());
        assert_eq!(NodeKind::parse("orthrus"), Some(NodeKind::Orthrus));
        assert_eq!(NodeKind::Orthrus.as_str(), "orthrus");
        assert!(NodeKind::Orthrus.limits().refuses.is_empty() && NodeKind::Orthrus.limits().heavy_at_once == Some(1), "orthrus builds, one heavy job at a time");
        assert!(fits(&n("orthrus", Some(NodeKind::Orthrus)), &doing("a00000000001", &["nix", "build"])).is_ok());
        assert!(NodeKind::Phobos < NodeKind::Orthrus && NodeKind::Orthrus < NodeKind::Planar, "the chooser prefers home machines: phobos, then orthrus, then Planar");
        assert_eq!(NodeKind::parse("exe.dev"), Some(NodeKind::Exe));
        assert_eq!(NodeKind::parse("laptop"), None);
    }

    #[test]
    fn the_chooser_takes_the_first_node_that_fits_in_a_fixed_order() {
        let nodes = vec![n("zz-exe", Some(NodeKind::Exe)), n("b-planar", Some(NodeKind::Planar)), n("odd", None), n("a-planar", Some(NodeKind::Planar)), n("phobos", Some(NodeKind::Phobos))];
        let (id, why) = choose(&nodes, &doing("a00000000001", &[])).unwrap();
        assert_eq!(id, "phobos", "light work stays at home");
        assert!(why.starts_with("chosen: phobos (phobos)"), "{why}");
        let (id, why) = choose(&nodes, &doing("a00000000001", &["nix"])).unwrap();
        assert_eq!(id, "a-planar", "heavy work goes to Planar, by id within a kind");
        assert!(why.contains("passed over phobos (a phobos node takes no nix work)"), "{why}");
        let mut big = doing("a00000000001", &["build"]);
        big.manifest.requires.as_mut().unwrap().min_mem_gb = Some(64);
        let mut planar_small = nodes.clone();
        planar_small.iter_mut().filter(|x| x.id == "zz-exe").for_each(|x| x.mem_gb = 128);
        assert_eq!(choose(&planar_small, &big).unwrap().0, "zz-exe", "requires still decide");
        let mut off = nodes.clone();
        off.iter_mut().filter(|x| x.kind == Some(NodeKind::Planar)).for_each(|x| x.online = false);
        assert_eq!(choose(&off, &doing("a00000000001", &["test"])).unwrap().0, "zz-exe", "an offline node is passed over");
        let mut reversed = nodes.clone();
        reversed.reverse();
        assert_eq!(choose(&reversed, &doing("a00000000001", &["test"])).unwrap().0, "a-planar", "the order of the facts does not matter");
        let e = choose(&[n("phobos", Some(NodeKind::Phobos))], &doing("a00000000001", &["build"])).unwrap_err();
        assert!(e.contains("no known node takes it") && e.contains("no build work"), "{e}");
        assert!(choose(&[], &doing("a00000000001", &[])).unwrap_err().contains("no node is known"));
    }

    #[test]
    fn one_heavy_job_at_a_time_counts_only_heavy_jobs_running_on_this_node() {
        let ev = |j: &Job| Event::JobQueued { at: "t".into(), job: j.clone() };
        let run = |id: &String| Event::StateSet { at: "t".into(), target: id.into(), state: State::Running, by: "praxis".into(), reason: "r".into() };
        let first = doing("a00000000001", &["heavy"]);
        let second = doing("a00000000002", &["heavy"]);
        let light = doing("a00000000003", &[]);
        let mut elsewhere = doing("a00000000004", &["heavy"]);
        elsewhere.manifest.runs_on = Some("orthrus".into());
        let phobos = Event::NodeSeen { at: "t".into(), node: n("phobos", Some(NodeKind::Phobos)) };
        let snap = Snapshot::from_events(&[phobos.clone(), ev(&first), ev(&second), ev(&light), ev(&elsewhere), run(&elsewhere.id)]);
        assert!(heavy_running(&snap, &second, "phobos").is_none(), "a heavy job placed on another node does not count");
        let snap = Snapshot::from_events(&[phobos.clone(), ev(&first), ev(&second), ev(&light), run(&first.id)]);
        assert_eq!(heavy_running(&snap, &second, "phobos").map(|j| j.id.as_str()), Some("a00000000001"));
        assert!(heavy_running(&snap, &light, "phobos").is_none(), "light work does not wait");
        assert!(heavy_running(&snap, &second, "planar-1").is_none(), "a node with no limit does not make it wait");
        let planar = Event::NodeSeen { at: "t".into(), node: n("planar-1", Some(NodeKind::Planar)) };
        let snap = Snapshot::from_events(&[planar, ev(&first), ev(&second), run(&first.id)]);
        assert!(heavy_running(&snap, &second, "planar-1").is_none());
    }

    #[test]
    fn the_report_says_how_the_job_was_placed() {
        let phobos = Event::NodeSeen { at: "t".into(), node: n("phobos", Some(NodeKind::Phobos)) };
        let snap = Snapshot::from_events(&[phobos]);
        let any = doing("a00000000001", &[]);
        assert_eq!(reason(&snap, &any, "phobos"), "chosen: phobos (phobos), the first known node that meets the job's requires and limits; limits here: no build, compile, test, nix, large-clone work, nice 10, -j2, 1 heavy job at a time");
        let mut signed = any.clone();
        signed.manifest.runs_on = Some("orthrus".into());
        assert_eq!(reason(&snap, &signed, "orthrus"), "signed: runs_on orthrus");
        let mut stay = any.clone();
        stay.manifest.runs_on = None;
        assert!(reason(&snap, &stay, "phobos").starts_with("manual: the manifest names boundary none; it runs where it was queued; limits here: "));
        assert!(check_here(&snap, &doing("a00000000002", &["build"]), "phobos").unwrap_err().to_string().contains("cannot run on phobos: a phobos node takes no build work"));
        assert!(check_here(&snap, &doing("a00000000002", &[]), "unannounced").is_ok(), "light work on a node with no fact keeps today's behaviour");
    }

    #[test]
    fn a_node_whose_limits_are_unknown_takes_no_heavy_work() {
        // PRAXIS_NODE unset ("unannounced") or a node with no fact: no limits can be read, so no heavy work runs there.
        let snap = Snapshot::from_events(&[Event::NodeSeen { at: "t".into(), node: n("odd", None) }]);
        for here in ["unannounced", "never-seen"] {
            let e = check_here(&snap, &doing("a00000000002", &["build"]), here).unwrap_err().to_string();
            assert!(e.contains("has not announced itself, so its limits are unknown"), "{e}");
            assert!(check_here(&snap, &doing("a00000000003", &["heavy"]), here).is_err(), "{here}");
            assert!(check_here(&snap, &doing("a00000000004", &[]), here).is_ok(), "{here}: light work runs");
        }
        // a node announced with no kind: its limits are unknown too
        let e = check_here(&snap, &doing("a00000000002", &["heavy"]), "odd").unwrap_err().to_string();
        assert!(e.contains("odd announced no kind, so its limits are unknown"), "{e}");
        assert!(check_here(&snap, &doing("a00000000004", &[]), "odd").is_ok());
        assert!(choose(&[n("odd", None)], &doing("a00000000002", &["nix"])).is_err(), "the chooser agrees: no heavy work on a node of no kind");
    }
}
