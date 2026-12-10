//! `praxis run` through the real binary: dry unless --apply, and a dry run's last line is the one that applies it.
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_praxis");

fn praxis(home: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("PRAXIS_STATE", home.join("state"))
        .env("PRAXIS_CHITIN_JOBS", home.join("chitin-jobs"))
        .env("PRAXIS_INTERPRETER", "/bin/sh")
        .env("PRAXIS_NO_SECRETS", "1")
        .output()
        .unwrap()
}

/// The job-name spec where praxis looks by default ($HOME/.local/state/fleet-decisions). Written by the test with
/// only the fields praxis reads; it is not a copy of the shared file.
fn name_spec(home: &Path) {
    let dir = home.join(".local/state/fleet-decisions");
    fs::create_dir_all(&dir).unwrap();
    let spec = serde_json::json!({ "$id": "fleet:job-name/1", "pattern": "^[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9-]*)*$", "maxLength": 64, "x-declare": { "line": "^# job: ([^ ]+) *$", "declareWithinLines": 20 }, "x-unique": true, "x-oneLivePerName": true });
    fs::write(dir.join("job-name.spec.json"), spec.to_string()).unwrap();
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn state(home: &Path, id: &str) -> String {
    let shown = praxis(home, &["show", id, "--json"]);
    assert!(shown.status.success(), "{}", text(&shown));
    serde_json::from_slice::<serde_json::Value>(&shown.stdout).unwrap()["state"].as_str().unwrap().to_string()
}

/// Queues a job named `name` and writes Bobby's apply signature for it where chitin keeps signed intents.
fn queue_signed(home: &Path, name: &str, script: &str, extra: &[&str]) -> String {
    fs::create_dir_all(home.join("chitin-jobs")).unwrap();
    let file = home.join("job.sh");
    fs::write(&file, script).unwrap();
    let mut args = vec!["queue", "--json", "--name", name, "--title", "t", "--why", "because", "--asker", "seat-a", "--kind", "legacy-script", "--boundary", "session", "--reason", "test", "--effect", "prints its mode", "--undo", "nothing to undo", "--no-chitin"];
    args.extend_from_slice(extra);
    let file_s = file.to_string_lossy().to_string();
    args.push(&file_s);
    let q = praxis(home, &args);
    assert!(q.status.success(), "{}", text(&q));
    let v: serde_json::Value = serde_json::from_slice(&q.stdout).unwrap();
    let (id, digest) = (v["id"].as_str().unwrap().to_string(), v["digest"].as_str().unwrap().to_string());
    let approval = serde_json::json!({ "id": "aabbccddeeff", "as": "bobby", "to": "seat-a", "text": format!("praxis-job: {id}\npraxis-digest: sha256:{digest}\npraxis-mode: apply\n"), "signed": { "at": praxis::clock::iso(praxis::clock::now_secs()), "verifier": "webauthn" }, "delivery": { "outcome": "written" }, "closed": null });
    fs::write(home.join("chitin-jobs/aabbccddeeff.json"), approval.to_string()).unwrap();
    id
}

#[test]
fn run_is_dry_by_default_and_its_last_line_applies_it() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let id = queue_signed(t.path(), "tidy/dry", "echo \"mode=$PRAXIS_MODE\"\n", &["--dry-mode"]);

    let dry = praxis(t.path(), &["run", "tidy/dry", "--no-report"]);
    assert!(dry.status.success(), "{}", text(&dry));
    let out = String::from_utf8_lossy(&dry.stdout).to_string();
    assert!(out.contains("mode=dry") && !out.contains("mode=apply"), "{out}");
    let last = out.lines().last().unwrap_or("");
    assert_eq!(last, "praxis run tidy/dry --apply", "{out}");
    assert_eq!(state(t.path(), &id), "waiting", "a dry run moves nothing");

    // the printed line, as given, applies it
    let mut args: Vec<&str> = last.split(' ').skip(1).collect();
    args.push("--no-report");
    let applied = praxis(t.path(), &args);
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(String::from_utf8_lossy(&applied.stdout).contains("mode=apply"), "{}", text(&applied));
    assert_eq!(state(t.path(), &id), "done");
}

#[test]
fn a_dry_run_of_a_job_without_a_dry_mode_runs_nothing_and_still_prints_the_apply_line() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let marker = t.path().join("ran");
    let id = queue_signed(t.path(), "tidy/plain", &format!("echo x > '{}'\n", marker.display()), &[]);
    let dry = praxis(t.path(), &["run", "tidy/plain", "--no-report"]);
    assert!(!dry.status.success(), "{}", text(&dry));
    let err = String::from_utf8_lossy(&dry.stderr).to_string();
    assert!(err.contains("declares no dry mode"), "{err}");
    assert_eq!(err.trim_end().lines().last(), Some("praxis run tidy/plain --apply"), "{err}");
    assert!(!marker.exists(), "the script ran on a dry run");
    assert_eq!(state(t.path(), &id), "waiting");
}
