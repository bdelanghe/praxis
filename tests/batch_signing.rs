//! End to end through the real binary: `praxis queue-batch` asks for one signature for the safe jobs, leaves the
//! widening out and names why, and refuses a batch with nothing safe in it. No chitin and no network.
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_praxis");
const BASE: &str = "https://sign.example.ts.net/sign";

fn praxis(home: &Path, args: &[&str]) -> Output {
    Command::new(BIN).args(args).env_clear().env("PATH", "/usr/bin:/bin").env("HOME", home).env("PRAXIS_STATE", home.join("state")).env("PRAXIS_SIGN_URL_BASE", BASE).output().unwrap()
}

/// The job-name spec where praxis looks by default, with only the fields praxis reads (as in sign_on_phone.rs).
fn name_spec(home: &Path) {
    let dir = home.join(".local/state/fleet-decisions");
    fs::create_dir_all(&dir).unwrap();
    let spec = serde_json::json!({ "$id": "fleet:job-name/1", "pattern": "^[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9-]*)*$", "maxLength": 64, "x-declare": { "line": "^# job: ([^ ]+) *$", "declareWithinLines": 20 }, "x-unique": true, "x-oneLivePerName": true });
    fs::write(dir.join("job-name.spec.json"), spec.to_string()).unwrap();
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn queue(home: &Path, script: &Path, name: &str, extra: &[&str]) -> String {
    let mut args = vec!["queue", "--json", "--name", name, "--title", name, "--why", "because", "--asker", "seat-a", "--kind", "claim", "--boundary", "sandbox", "--path", "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin", "--effect", "prints a line", "--undo", "nothing to undo", "--no-chitin"];
    args.extend_from_slice(extra);
    args.push(script.to_str().unwrap());
    let q = praxis(home, &args);
    assert!(q.status.success(), "{}", text(&q));
    let v: serde_json::Value = serde_json::from_slice(&q.stdout).unwrap();
    v["id"].as_str().unwrap().to_string()
}

#[test]
fn queue_batch_asks_once_for_the_safe_jobs_and_names_the_widening_it_left_out() {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    name_spec(&home);
    let script = t.path().join("job.sh");
    fs::write(&script, "echo hi\n").unwrap();
    let a = queue(&home, &script, "batch/a", &[]);
    let b = queue(&home, &script, "batch/b", &[]);
    let wide = queue(&home, &script, "batch/wide", &["--network"]);

    let o = praxis(&home, &["queue-batch", "--json", "--no-chitin", &a, "batch/b", &wide]);
    assert!(o.status.success(), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["jobs"], serde_json::json!([a, b]), "{v}");
    assert_eq!(v["left_out"], serde_json::json!([{ "id": wide, "name": "batch/wide", "reasons": "reaches the network" }]), "{v}");
    let (id, digest) = (v["batch"].as_str().unwrap(), v["digest"].as_str().unwrap());
    assert_eq!(v["sign_url"], format!("{BASE}?batch={id}&digest=sha256:{digest}").as_str());
    assert_eq!(v["signing"], "not asked for a signature (--no-chitin)");

    let plain = praxis(&home, &["queue-batch", "--no-chitin", &a, &b, &wide]);
    let out = text(&plain);
    assert!(plain.status.success() && out.contains("one signature for 2 jobs, each runs once"), "{out}");
    assert!(out.contains(&format!("left out, signed alone:\n  {wide} batch/wide: reaches the network; queue it alone for its own signature")), "{out}");

    // a widening alone is not a batch: it is signed alone
    let alone = praxis(&home, &["queue-batch", "--no-chitin", &wide]);
    assert!(!alone.status.success() && text(&alone).contains("nothing to batch") && text(&alone).contains("reaches the network"), "{}", text(&alone));

    // and the review names what widens before anything is signed
    let shown = praxis(&home, &["show", &wide]);
    assert!(text(&shown).contains("reaches the network; signed alone"), "{}", text(&shown));
}
