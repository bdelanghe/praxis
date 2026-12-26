//! End to end through the real binary: phobos queues a job placed on orthrus, `sync-node` pushes it over a
//! fake `ssh` (which just runs `praxis node-serve` against orthrus's own state dir), orthrus runs it under an
//! approval that sits in orthrus's own chitin jobs dir, and the next `sync-node` brings the result home.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_praxis");

fn praxis(home: &Path, state: &Path, node: &str, extra: &[(&str, &str)], args: &[&str]) -> Output {
    let mut c = Command::new(BIN);
    c.args(args).env_clear().env("PATH", "/usr/bin:/bin").env("HOME", home).env("PRAXIS_STATE", state).env("PRAXIS_NODE", node);
    for (k, v) in extra {
        c.env(k, v);
    }
    c.output().unwrap()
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

#[test]
fn a_job_placed_on_orthrus_runs_there_under_its_own_approval_and_the_result_comes_home() {
    if !Path::new("/usr/bin/env").exists() {
        eprintln!("skipped: no /usr/bin/env here (the fake ssh and the test's PATH use /usr/bin:/bin)");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let (home, phobos, orthrus, chitin) = (t.path().join("home"), t.path().join("phobos"), t.path().join("orthrus"), t.path().join("chitin-jobs"));
    for d in [&home, &chitin] {
        fs::create_dir_all(d).unwrap();
    }
    // the far side of ssh: runs the forced command with the node's own environment
    let ssh = t.path().join("ssh");
    fs::write(&ssh, format!("#!/bin/sh\nexec env -i PATH=/usr/bin:/bin HOME='{}' PRAXIS_STATE='{}' PRAXIS_NODE=orthrus PRAXIS_NO_SECRETS=1 '{}' node-serve\n", home.display(), orthrus.display(), BIN)).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    let ssh_s = ssh.to_string_lossy().to_string();
    let script = t.path().join("job.sh");
    fs::write(&script, "echo hello-orthrus\n").unwrap();

    // 1. queue on phobos, placed on orthrus (orthrus has no spec file: it runs the signed name as is)
    name_spec(&home);
    let q = praxis(&home, &phobos, "phobos", &[], &["queue", "--json", "--name", "ship/it", "--title", "ship it (really)", "--why", "because", "--asker", "seat-a", "--kind", "legacy-script", "--boundary", "session", "--reason", "test", "--effect", "prints a line", "--undo", "nothing to undo", "--runs-on", "orthrus", "--no-chitin", script.to_str().unwrap()]);
    assert!(q.status.success(), "{}", text(&q));
    let id = serde_json::from_slice::<serde_json::Value>(&q.stdout).unwrap()["id"].as_str().unwrap().to_string();

    // it must not run on phobos
    let wrong = praxis(&home, &phobos, "phobos", &[], &["run", &id, "--no-report"]);
    assert!(!wrong.status.success() && text(&wrong).contains("placed on orthrus"), "{}", text(&wrong));

    // 2. push
    let s1 = praxis(&home, &phobos, "phobos", &[("PRAXIS_SSH", &ssh_s)], &["sync-node", "orthrus", "--no-report"]);
    assert!(s1.status.success(), "{}", text(&s1));
    assert!(text(&s1).contains("pushed 2 events (2 accepted, 0 rejected)"), "{}", text(&s1));

    // 3. orthrus has it, shows the digest, and runs only once an approval bound to that digest is in its own chitin
    let shown = praxis(&home, &orthrus, "orthrus", &[], &["show", &id, "--json"]);
    assert!(shown.status.success(), "{}", text(&shown));
    let digest = serde_json::from_slice::<serde_json::Value>(&shown.stdout).unwrap()["digest"].as_str().unwrap().to_string();
    let run_env = [("PRAXIS_CHITIN_JOBS", chitin.to_str().unwrap()), ("PRAXIS_INTERPRETER", "/bin/sh"), ("PRAXIS_NO_SECRETS", "1")];
    let unsigned = praxis(&home, &orthrus, "orthrus", &run_env, &["run", &id, "--apply", "--no-report"]);
    assert!(!unsigned.status.success() && text(&unsigned).contains("NOT-APPROVED"), "{}", text(&unsigned));
    // Signed by hand for orthrus's own account, with no terminal: the node's runs are not started from one.
    let approval = serde_json::json!({ "id": "aabbccddeeff", "as": "bobby", "to": "seat-a", "text": format!("praxis-job: {id}\npraxis-digest: sha256:{digest}\npraxis-mode: apply\npraxis-start: uid {}\n", praxis::approval::own_uid()), "signed": { "at": praxis::clock::iso(praxis::clock::now_secs()), "verifier": "webauthn" }, "delivery": { "outcome": "written" }, "closed": null });
    fs::write(chitin.join("aabbccddeeff.json"), approval.to_string()).unwrap();
    let ran = praxis(&home, &orthrus, "orthrus", &run_env, &["run", &id, "--apply", "--no-report"]);
    assert!(ran.status.success(), "{}", text(&ran));
    assert!(text(&ran).starts_with("started ship/it, run "), "{}", text(&ran));
    // the run is detached: wait for it to end, then read its output
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let s = praxis(&home, &orthrus, "orthrus", &[], &["show", &id, "--json"]);
        let st = serde_json::from_slice::<serde_json::Value>(&s.stdout).unwrap()["state"].as_str().unwrap_or("").to_string();
        if st == "done" || st == "failed" || std::time::Instant::now() > until {
            assert_eq!(st, "done", "{}", text(&s));
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let log = praxis(&home, &orthrus, "orthrus", &[], &["log", &id]);
    assert!(text(&log).contains("hello-orthrus"), "{}", text(&log));

    // 4. the result comes home
    let s2 = praxis(&home, &phobos, "phobos", &[("PRAXIS_SSH", &ssh_s)], &["sync-node", "orthrus", "--no-report"]);
    assert!(s2.status.success(), "{}", text(&s2));
    let back = praxis(&home, &phobos, "phobos", &[], &["show", &id, "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&back.stdout).unwrap();
    assert_eq!(v["state"], "done", "{v}");
    // Two runs on the record, each exactly once: orthrus's refusal of the unsigned attempt above, and the real
    // execution. (Not a double pull: the ids differ, and the third sync below adds nothing.)
    let runs = v["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 2, "{v}");
    assert_ne!(runs[0]["id"], runs[1]["id"]);
    assert!(runs[0]["summary"].as_str().unwrap().starts_with("refused: NOT-APPROVED"), "{}", runs[0]["summary"]);
    assert_eq!(runs[1]["exit"], 0);
    assert_eq!(runs.iter().filter(|r| r["exit"] == 0).count(), 1, "exactly one execution");
    let log = praxis(&home, &phobos, "phobos", &[], &["log", &id]);
    assert!(text(&log).contains("hello-orthrus"), "the log came back with the run: {}", text(&log));
    let reports = praxis(&home, &phobos, "phobos", &[], &["query", "job-reports", &id]);
    assert!(text(&reports).contains("\"node\":\"orthrus\""), "{}", text(&reports));

    // 5. nothing left to do, and a repeat changes nothing
    let s3 = praxis(&home, &phobos, "phobos", &[("PRAXIS_SSH", &ssh_s)], &["sync-node", "orthrus", "--no-report"]);
    assert!(text(&s3).contains("pulled 0 new"), "{}", text(&s3));
    let list = praxis(&home, &phobos, "phobos", &[], &["list", "--json"]);
    assert_eq!(String::from_utf8_lossy(&list.stdout).trim(), "[]");
}

/// Both push halves say, on stderr, which job was left here and why; stdout stays the request, or chitin's own line.
#[test]
fn the_push_halves_name_a_job_left_here_on_stderr() {
    let t = tempfile::tempdir().unwrap();
    let (home, phobos) = (t.path().join("home"), t.path().join("phobos"));
    fs::create_dir_all(&home).unwrap();
    name_spec(&home);
    let script = t.path().join("job.sh");
    fs::write(&script, "echo hi\n").unwrap();
    let n = praxis(&home, &phobos, "phobos", &[], &["node", "announce", "--id", "planar-1", "--kind", "planar"]);
    assert!(n.status.success(), "{}", text(&n));
    let q = praxis(&home, &phobos, "phobos", &[], &["queue", "--json", "--name", "left/here", "--title", "left here", "--why", "because", "--asker", "seat-a", "--kind", "legacy-script", "--boundary", "session", "--reason", "test", "--effect", "prints a line", "--undo", "nothing to undo", "--runs-on", "anywhere", "--no-chitin", script.to_str().unwrap()]);
    assert!(q.status.success(), "{}", text(&q));
    let id = serde_json::from_slice::<serde_json::Value>(&q.stdout).unwrap()["id"].as_str().unwrap().to_string();
    // A sign for it was used here, so the pass leaves it here.
    let j = praxis::journal::Journal::open(&phobos).unwrap();
    j.append(&praxis::journal::Event::ApprovalConsumed { at: "2026-12-26T00:00:00Z".into(), approval: "aabbccddeeff".into(), job: id.clone(), intent: Some("aabbccddeeff".into()) }).unwrap();
    let left = format!("planar-1: job {id} is not sent to planar-1: a sign for it was already used");

    let r = praxis(&home, &phobos, "phobos", &[], &["sync-node", "planar-1", "--request", "push"]);
    assert!(r.status.success(), "{}", text(&r));
    assert_eq!(String::from_utf8_lossy(&r.stderr).trim(), left);
    for l in String::from_utf8_lossy(&r.stdout).lines() {
        assert!(serde_json::from_str::<serde_json::Value>(l).is_ok(), "stdout is the request alone: {l}");
    }

    let chitin = t.path().join("chitin");
    fs::write(&chitin, "#!/bin/sh\necho said\n").unwrap();
    fs::set_permissions(&chitin, fs::Permissions::from_mode(0o755)).unwrap();
    let s = praxis(&home, &phobos, "phobos", &[("PRAXIS_CHITIN", chitin.to_str().unwrap())], &["sync-node", "planar-1", "--say", "push", "--to", "runner"]);
    assert!(s.status.success(), "{}", text(&s));
    assert_eq!(String::from_utf8_lossy(&s.stderr).trim(), left);
    assert_eq!(String::from_utf8_lossy(&s.stdout).trim(), "said");
}
