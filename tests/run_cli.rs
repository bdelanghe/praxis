//! `praxis run` through the real binary: dry unless --apply, and a dry run's last line is the one that applies it.
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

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
    assert_eq!(wait_for_end(t.path(), &id), "done");
    let log = praxis(t.path(), &["log", "tidy/dry"]);
    assert!(String::from_utf8_lossy(&log.stdout).contains("mode=apply"), "{}", text(&log));
}

#[test]
fn runs_lists_every_run_newest_first_on_plain_lines_name_first() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let none = praxis(t.path(), &["runs"]);
    assert_eq!(String::from_utf8_lossy(&none.stdout).trim(), "No runs.", "{}", text(&none));
    let id = queue_signed(t.path(), "tidy/list", "echo \"mode=$PRAXIS_MODE\"\n", &["--dry-mode"]);
    assert!(praxis(t.path(), &["run", "tidy/list", "--no-report"]).status.success());
    assert!(praxis(t.path(), &["run", "tidy/list", "--apply", "--no-report"]).status.success());
    assert_eq!(wait_for_end(t.path(), &id), "done");
    let runs = praxis(t.path(), &["runs"]);
    assert!(runs.status.success(), "{}", text(&runs));
    let out = String::from_utf8_lossy(&runs.stdout).to_string();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(lines[0].starts_with("tidy/list: done, apply, on unannounced (session), run ") && lines[0].ends_with("; last line: mode=apply"), "{out}");
    assert!(lines[1].starts_with("tidy/list: done, dry, on unannounced (session), run ") && lines[1].ends_with("; last line: mode=dry"), "{out}");
    let json = praxis(t.path(), &["runs", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!((v[0]["state"].as_str(), v[0]["dry"].as_bool(), v[1]["dry"].as_bool()), (Some("done"), Some(false), Some(true)), "{v}");
}

/// The state once the job's run has ended (done or failed), waiting up to 20 s for a detached run.
fn wait_for_end(home: &Path, id: &str) -> String {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let s = state(home, id);
        if s == "done" || s == "failed" || Instant::now() > until {
            return s;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The real sleep, from this test's PATH (a nix build has no /bin/sleep).
fn real_sleep() -> String {
    let found = std::env::var("PATH").unwrap_or_default().split(':').map(|d| Path::new(d).join("sleep")).find(|p| p.is_file());
    found.map_or("/bin/sleep".into(), |p| p.to_string_lossy().to_string())
}

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[test]
fn an_apply_starts_detached_returns_at_once_with_one_line_and_outlives_its_caller() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let marker = t.path().join("finished");
    let id = queue_signed(t.path(), "tidy/slow", &format!("'{}' 2\necho slow-done\necho x > '{}'\n", real_sleep(), marker.display()), &[]);

    // The caller runs in a process group of its own, which stands for its tab or terminal.
    let began = Instant::now();
    let child = Command::new(BIN)
        .args(["run", "tidy/slow", "--apply", "--no-report"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", t.path())
        .env("PRAXIS_STATE", t.path().join("state"))
        .env("PRAXIS_CHITIN_JOBS", t.path().join("chitin-jobs"))
        .env("PRAXIS_INTERPRETER", "/bin/sh")
        .env("PRAXIS_NO_SECRETS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let group = child.id() as i32;
    let out = child.wait_with_output().unwrap();
    let took = began.elapsed();
    assert!(out.status.success(), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(stdout.lines().count(), 1, "one line: {stdout}");
    assert!(stdout.starts_with("started tidy/slow, run ") && stdout.contains("apply") && stdout.contains(".log") && stdout.contains("check:"), "{stdout}");
    assert!(took < Duration::from_secs(1), "the start took {took:?}; the job itself sleeps 2 s");
    assert_ne!(state(t.path(), &id), "done", "the start did not wait for the run");

    // Close the caller: everything left in its process group gets a hangup, then a kill.
    // SAFETY: kill(2) takes plain integers and touches no memory of ours.
    unsafe {
        kill(-group, 1);
        kill(-group, 9);
    }
    assert_eq!(wait_for_end(t.path(), &id), "done", "the run outlived its caller");
    assert!(marker.exists());
    let rid = stdout.split("run ").nth(1).unwrap().split(',').next().unwrap();
    let log = fs::read_to_string(t.path().join("state/runs").join(format!("{rid}.log"))).unwrap();
    assert!(log.contains("slow-done"), "the run's output is in its log: {log}");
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
