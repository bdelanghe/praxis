//! `praxis live <name>` is what start-run.sh asks before it starts a run: is a run of this name live, Praxis's
//! or start-run's own? Exit 0 and one line: yes. 1: no. 2: praxis cannot tell (start-run refuses then too).
use praxis::journal::{Event, Journal};
use praxis::model::{Boundary, State};
use praxis::ops::{self, QueueSpec};
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_praxis");

fn live(home: &Path, args: &[&str]) -> Output {
    Command::new(BIN).arg("live").args(args).env_clear().env("PATH", "/usr/bin:/bin").env("HOME", home).env("PRAXIS_STATE", home.join("state")).env("RUNS_DIR", home.join("runs")).output().unwrap()
}

fn line(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

#[test]
fn praxis_live_answers_start_run_for_praxis_runs_and_start_run_runs() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path();
    let o = live(h, &["land/home"]);
    assert_eq!(o.status.code(), Some(1), "nothing is live: {}", line(&o));
    assert!(o.stdout.is_empty());

    // Praxis is running land/home
    let j = Journal::open(h.join("state")).unwrap();
    let spec = serde_json::json!({ "$id": "fleet:job-name/1", "pattern": praxis::name::IMPLEMENTED_PATTERN, "maxLength": 64, "x-declare": { "line": praxis::name::IMPLEMENTED_DECLARE, "declareWithinLines": 20 } });
    let names = praxis::name::parse(&spec.to_string(), Path::new("test-spec.json")).unwrap();
    let q = QueueSpec { name: "land/home".into(), title: "land home".into(), why: "because".into(), asker: "seat-a".into(), kind: "legacy-script".into(), boundary: Some(Boundary::Session), reason: Some("test".into()), effect: "prints".into(), undo: Some("nothing to undo".into()), script: Some(b"echo here".to_vec()), timeout_secs: Some(10), ..Default::default() };
    let job = ops::queue(&j, q, &names).unwrap();
    let o = live(h, &["land/home"]);
    assert_eq!(o.status.code(), Some(1), "queued is not live: {}", line(&o));
    j.append(&Event::StateSet { at: praxis::clock::now_iso(), target: job.id.clone(), state: State::Running, by: "praxis".into(), reason: "run started".into() }).unwrap();
    let o = live(h, &["land/home"]);
    assert_eq!(o.status.code(), Some(0), "{}", line(&o));
    assert!(line(&o).contains(&format!("praxis job {}", job.id)) && line(&o).lines().count() == 1, "{}", line(&o));
    assert_eq!(live(h, &["land/other"]).status.code(), Some(1));

    // start-run is running post/reviews: a running record whose pid is alive
    let mut c = Command::new("/bin/sh").args(["-c", "read x"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    fs::create_dir_all(h.join("runs")).unwrap();
    let rec = serde_json::json!({"name": "post/reviews", "kind": "POST-reviews", "pid": c.id(), "state": "running"});
    fs::write(h.join("runs/20261210T120000Z-post-reviews.json"), rec.to_string()).unwrap();
    let o = live(h, &["post/reviews"]);
    assert_eq!(o.status.code(), Some(0), "{}", line(&o));
    assert!(line(&o).contains("start-run run 20261210T120000Z-post-reviews"), "{}", line(&o));
    c.kill().unwrap();
    c.wait().unwrap();
    assert_eq!(live(h, &["post/reviews"]).status.code(), Some(1), "its pid ended: stale, not live");

    // asked wrong, praxis cannot tell: 2, never the "not live" 1
    let o = live(h, &[]);
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
}
