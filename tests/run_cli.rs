//! `praxis run` through the real binary: dry unless --apply, and a dry run's last line is the one that applies it.
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_praxis");

/// praxis with a clean environment: only what it needs, all under `home`.
fn cmd(home: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("PRAXIS_STATE", home.join("state"))
        .env("PRAXIS_CHITIN_JOBS", home.join("chitin-jobs"))
        .env("PRAXIS_INTERPRETER", "/bin/sh")
        .env("PRAXIS_NO_SECRETS", "1");
    c
}

fn praxis(home: &Path, args: &[&str]) -> Output {
    cmd(home).args(args).output().unwrap()
}

/// praxis as seat `seat` (CHITIN_TITLE), which is who owns the runs it starts.
fn praxis_as(home: &Path, seat: &str, args: &[&str]) -> Output {
    cmd(home).args(args).env("CHITIN_TITLE", seat).output().unwrap()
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
    let child = cmd(t.path())
        .args(["run", "tidy/slow", "--apply", "--no-report"])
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

/// The first line of `praxis runs` once it contains `want`, waiting up to 20 s.
fn wait_for_newest(home: &Path, want: &str) -> String {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let o = praxis(home, &["runs"]);
        let first = String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").to_string();
        if first.contains(want) || Instant::now() > until {
            return first;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn only_its_owner_may_stop_a_run_and_a_stop_ends_its_whole_process_group() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let late = t.path().join("late");
    // The writer runs in the background, in the job's process group: ending only the shell would leave it running.
    let script = format!("('{}' 3; echo x > '{}') &\necho began\nwait\n", real_sleep(), late.display());
    let id = queue_signed(t.path(), "tidy/stop", &script, &[]);
    let started = praxis_as(t.path(), "seat-a", &["run", "tidy/stop", "--apply", "--no-report"]);
    assert!(started.status.success(), "{}", text(&started));
    let first = wait_for_newest(t.path(), "last line: began");
    assert!(first.starts_with("tidy/stop: running, apply"), "{first}");

    let refused = praxis_as(t.path(), "seat-b", &["stop", "tidy/stop"]);
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(text(&refused).contains("only its owner may stop run") && text(&refused).contains("seat-a started it, and you are seat-b"), "{}", text(&refused));
    assert!(wait_for_newest(t.path(), "").starts_with("tidy/stop: running"), "a refused stop stops nothing");

    let stopped = praxis_as(t.path(), "seat-a", &["stop", "tidy/stop"]);
    assert!(stopped.status.success(), "{}", text(&stopped));
    let line = String::from_utf8_lossy(&stopped.stdout).to_string();
    assert!(line.starts_with("tidy/stop: stopped, apply"), "{line}");
    assert_eq!(wait_for_end(t.path(), &id), "failed", "a stopped job can be run again");
    std::thread::sleep(Duration::from_secs(4));
    assert!(!late.exists(), "the job's background writer outlived the stop");
    assert!(wait_for_newest(t.path(), "").starts_with("tidy/stop: stopped, apply"));

    let again = praxis_as(t.path(), "seat-a", &["stop", "tidy/stop"]);
    assert!(!again.status.success() && text(&again).contains("has already ended"), "{}", text(&again));
    let none = praxis_as(t.path(), "seat-a", &["stop", "tidy/nothing"]);
    assert!(!none.status.success() && text(&none).contains("no run has the id or name"), "{}", text(&none));
}

#[test]
fn follow_prints_a_runs_log_as_it_grows_and_ends_with_its_line() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    queue_signed(t.path(), "tidy/follow", &format!("echo one\n'{}' 1\necho two\n", real_sleep()), &[]);
    let started = praxis(t.path(), &["run", "tidy/follow", "--apply", "--no-report"]);
    assert!(started.status.success(), "{}", text(&started));
    let stdout = String::from_utf8_lossy(&started.stdout).to_string();
    let rid = stdout.split("run ").nth(1).unwrap().split(',').next().unwrap().to_string();

    // By the id just printed, at once: it waits for the run to register, prints its log, and ends when the run does.
    let followed = praxis(t.path(), &["follow", &rid]);
    assert!(followed.status.success(), "{}", text(&followed));
    let out = String::from_utf8_lossy(&followed.stdout).to_string();
    let lines: Vec<&str> = out.lines().collect();
    let (one, two) = (lines.iter().position(|l| *l == "one"), lines.iter().position(|l| *l == "two"));
    assert!(one.is_some() && two > one, "{out}");
    let last = lines.last().unwrap();
    assert!(last.starts_with("tidy/follow: done, apply") && last.contains(&format!("run {rid};")), "{out}");

    // By name, after it ended: the whole log and the same last line.
    let again = praxis(t.path(), &["follow", "tidy/follow"]);
    let again = String::from_utf8_lossy(&again.stdout).to_string();
    assert!(again.lines().any(|l| l == "two") && again.lines().last() == Some(*last), "{again}");
}

#[test]
fn serve_runs_serves_the_same_json_as_praxis_runs_json_and_the_page() {
    use std::io::{BufRead, BufReader, Read, Write};
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    queue_signed(t.path(), "tidy/page", "echo \"mode=$PRAXIS_MODE\"\n", &["--dry-mode"]);
    assert!(praxis(t.path(), &["run", "tidy/page", "--no-report"]).status.success());
    let cli = praxis(t.path(), &["runs", "--json"]);
    assert!(cli.status.success(), "{}", text(&cli));

    // Loopback only, on a free port; it says where on its first line.
    let mut server = cmd(t.path()).arg("serve-runs").env("PRAXIS_RUNS_ADDR", "127.0.0.1:0").stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut first = String::new();
    BufReader::new(server.stdout.take().unwrap()).read_line(&mut first).unwrap();
    let addr = first.split("http://").nth(1).and_then(|r| r.split('/').next()).unwrap_or_else(|| panic!("{first:?}")).to_string();
    assert!(addr.starts_with("127.0.0.1:"), "{first}");
    let get = |path: &str| -> String {
        let mut c = std::net::TcpStream::connect(&addr).unwrap();
        write!(c, "GET {path} HTTP/1.1\r\nHost: praxis\r\nConnection: close\r\n\r\n").unwrap();
        let mut raw = String::new();
        c.read_to_string(&mut raw).unwrap();
        raw.split_once("\r\n\r\n").unwrap().1.to_string()
    };
    let json = get("/runs.json");
    let page = get("/");

    // The record is the event source: another praxis process writing a run wakes the stream, with no look on a timer.
    let mut events = std::net::TcpStream::connect(&addr).unwrap();
    write!(events, "GET /events HTTP/1.1\r\nHost: praxis\r\n\r\n").unwrap();
    events.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut got = String::new();
    let read_until = |events: &mut std::net::TcpStream, got: &mut String, want: &str| {
        let until = Instant::now() + Duration::from_secs(20);
        let mut b = [0u8; 8192];
        while !got.contains(want) {
            assert!(Instant::now() < until, "never got {want:?}: {got:?}");
            if let Ok(n) = events.read(&mut b) {
                got.push_str(&String::from_utf8_lossy(&b[..n]));
            }
        }
    };
    read_until(&mut events, &mut got, "\r\n\r\n");
    assert!(!got.contains("event: runs"), "no event before a change: {got}");
    assert!(praxis(t.path(), &["run", "tidy/page", "--no-report"]).status.success());
    read_until(&mut events, &mut got, "\n\n");
    server.kill().unwrap();
    server.wait().unwrap();
    let data = got.lines().find_map(|l| l.strip_prefix("data: ")).unwrap_or_else(|| panic!("{got}"));
    let after: serde_json::Value = serde_json::from_str(data).unwrap();
    assert_eq!(after.as_array().map(Vec::len), Some(2), "the event carries the list with the new run: {after}");

    assert_eq!(json, String::from_utf8_lossy(&cli.stdout).trim_end(), "GET /runs.json is praxis runs --json");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!((v[0]["name"].as_str(), v[0]["dry"].as_bool()), (Some("tidy/page"), Some(true)), "{v}");
    assert!(page.contains("<h1>Praxis runs</h1>") && page.contains("<li>tidy/page: done, dry, on unannounced (session), run "), "{page}");
}
