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
    let id = v["id"].as_str().unwrap().to_string();
    sign_apply(home, &id, v["digest"].as_str().unwrap());
    id
}

/// Writes Bobby's apply signature for job `id` (digest `digest`) where chitin keeps signed intents.
/// Signed by hand for this account with no terminal: a test may run without one (the detached run starts on the
/// ticket its foreground start issued, so it needs none of its own).
fn sign_apply(home: &Path, id: &str, digest: &str) {
    fs::create_dir_all(home.join("chitin-jobs")).unwrap();
    let approval = serde_json::json!({ "id": "aabbccddeeff", "as": "bobby", "to": "seat-a", "text": format!("praxis-job: {id}\npraxis-digest: sha256:{digest}\npraxis-mode: apply\npraxis-start: uid {}\n", praxis::approval::own_uid()), "signed": { "at": praxis::clock::iso(praxis::clock::now_secs()), "verifier": "webauthn" }, "delivery": { "outcome": "written" }, "closed": null });
    fs::write(home.join("chitin-jobs/aabbccddeeff.json"), approval.to_string()).unwrap();
}

/// Every error praxis prints is one line: a newline, U+2028 or a bidi char inside it (here, from the command line) is
/// escaped at the printer, so outside text in an error cannot forge a second line or reorder it.
#[test]
fn an_error_is_one_escaped_line_whatever_text_it_carries() {
    let t = tempfile::tempdir().unwrap();
    let o = praxis(t.path(), &["no-such\npraxis: forged\u{2028}x\u{202E}y"]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    let line = err.lines().find(|l| l.starts_with("praxis: ")).expect("the error line");
    assert_eq!(line, "praxis: unknown command no-such\\u{000A}praxis: forged\\u{2028}x\\u{202E}y", "{err}");
    assert_eq!(err.lines().filter(|l| l.starts_with("praxis: ")).count(), 1, "{err}");
    assert!(!err.chars().any(|c| c == '\u{2028}' || c == '\u{202E}'), "{err:?}");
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
fn an_apply_says_started_only_once_the_run_has_passed_its_own_checks() {
    // review M5: the detached run resolves secrets and gates again; a refusal there must reach the caller, not "started".
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let marker = t.path().join("ran");
    let id = queue_signed(t.path(), "tidy/secret", &format!("echo x > '{}'\n", marker.display()), &["--secret", "op-item"]);
    // PRAXIS_NO_SECRETS (cmd): this node has no secret source, which only the detached run finds out
    let o = praxis(t.path(), &["run", "tidy/secret", "--apply", "--no-report"]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("started"), "{}", text(&o));
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(err.contains("did not start") && err.contains("no secret source"), "{err}");
    assert_eq!(state(t.path(), &id), "waiting");
    assert!(!marker.exists());
}

#[test]
fn a_detached_run_without_its_foreground_start_ticket_runs_nothing() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let marker = t.path().join("ran");
    let id = queue_signed(t.path(), "tidy/ticket", &format!("echo x > '{}'\n", marker.display()), &[]);
    // no ticket on stdin, then a ticket for another run id
    let none = cmd(t.path()).args(["__run", &id, "--run-id", "0123456789ab", "--apply", "--no-report"]).stdin(Stdio::null()).output().unwrap();
    assert!(!none.status.success() && text(&none).contains("was not handed a start ticket"), "{}", text(&none));
    let mut c = cmd(t.path()).args(["__run", &id, "--run-id", "0123456789ab", "--apply", "--no-report"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    {
        use std::io::Write;
        let forged = format!("{{\"run\":\"ba9876543210\",\"job\":\"{id}\",\"digest\":\"x\",\"boundary\":\"session\",\"inputs\":\"x\"}}");
        c.stdin.take().unwrap().write_all(forged.as_bytes()).unwrap();
    }
    let other = c.wait_with_output().unwrap();
    assert!(!other.status.success() && text(&other).contains("start ticket for another run"), "{}", text(&other));
    assert!(!marker.exists(), "the job ran without its ticket");
    assert_eq!(state(t.path(), &id), "waiting");
    // the foreground start hands it the ticket, and it runs
    assert!(praxis(t.path(), &["run", "tidy/ticket", "--apply", "--no-report"]).status.success());
    assert_eq!(wait_for_end(t.path(), &id), "done");
    assert!(marker.exists());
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
    // One error line, which ends with the apply command (every printed error is one line: main.rs:455).
    let lines: Vec<&str> = err.lines().filter(|l| l.starts_with("praxis: ")).collect();
    assert_eq!(lines.len(), 1, "{err}");
    assert!(lines[0].starts_with(&format!("praxis: job {id} declares no dry mode (queue --dry-mode, or a `# praxis-dry-mode: yes` line ")), "{err}");
    assert!(lines[0].ends_with(", then apply with: praxis run tidy/plain --apply"), "{err}");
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
fn follow_refuses_a_log_that_is_there_and_cannot_be_read() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    queue_signed(t.path(), "tidy/unreadable", "echo one\n", &[]);
    let started = praxis(t.path(), &["run", "tidy/unreadable", "--apply", "--no-report"]);
    assert!(started.status.success(), "{}", text(&started));
    let rid = String::from_utf8_lossy(&started.stdout).split("run ").nth(1).unwrap().split(',').next().unwrap().to_string();
    assert!(praxis(t.path(), &["follow", &rid]).status.success(), "the run ends and its log reads first");
    let json = praxis(t.path(), &["runs", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let log = std::path::PathBuf::from(v[0]["log"].as_str().filter(|l| !l.is_empty()).unwrap_or_else(|| panic!("{v}")));
    // The log is still there but cannot be read (a symlink to itself: ELOOP, not NotFound).
    std::fs::remove_file(&log).unwrap();
    std::os::unix::fs::symlink(&log, &log).unwrap();
    let followed = praxis(t.path(), &["follow", &rid]);
    let all = text(&followed);
    assert!(!followed.status.success() && all.contains("could not be read") && !all.lines().any(|l| l == "one"), "{all}");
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

#[test]
fn praxis_retire_is_dry_by_default_and_an_imported_script_retires_after_its_first_real_run() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    // A fleet-decisions-shaped folder under this test's own HOME; never the real one.
    let dir = t.path().join(".local/state/fleet-decisions");
    let body = "#!/bin/sh\n# job: land/cli\n# from: seat-a\necho landed\n";
    fs::write(dir.join("land-cli.sh"), body).unwrap();
    fs::write(dir.join("switch-x.sh"), "#!/bin/sh\necho no name\n").unwrap();
    // Its place in retired/ is taken, so the run's own retire keeps it and says why.
    fs::create_dir_all(dir.join("retired")).unwrap();
    fs::write(dir.join("retired/land-cli.sh"), "an older one\n").unwrap();

    let dir_s = dir.to_string_lossy().to_string();
    let imp = praxis(t.path(), &["import-fleet-run", &dir_s, "--declared"]);
    assert!(imp.status.success(), "{}", text(&imp));
    let out = String::from_utf8_lossy(&imp.stdout).to_string();
    assert!(out.contains("land/cli") && out.contains("skipped switch-x.sh: no `# job: <name>` line"), "{out}");
    let shown: serde_json::Value = serde_json::from_slice(&praxis(t.path(), &["show", "land/cli", "--json"]).stdout).unwrap();
    let id = shown["job"]["id"].as_str().unwrap().to_string();
    sign_apply(t.path(), &id, shown["digest"].as_str().unwrap());

    let run = praxis(t.path(), &["run", "land/cli", "--apply", "--no-report"]);
    assert!(run.status.success(), "{}", text(&run));
    assert_eq!(wait_for_end(t.path(), &id), "done");
    assert!(dir.join("land-cli.sh").exists(), "retired/ already had one; nothing is overwritten");
    assert_eq!(fs::read_to_string(dir.join("retired/land-cli.sh")).unwrap(), "an older one\n");

    // The test's own blocker goes; now praxis retire shows the move and makes it only with --apply.
    fs::remove_file(dir.join("retired/land-cli.sh")).unwrap();
    for args in [&["retire"][..], &["retire", "--dry-run"][..]] {
        let dry = praxis(t.path(), args);
        assert!(dry.status.success(), "{}", text(&dry));
        let out = String::from_utf8_lossy(&dry.stdout).to_string();
        assert!(out.contains("would retire ") && out.contains("land-cli.sh"), "{out}");
        assert_eq!(out.trim_end().lines().last(), Some("praxis retire --apply"), "{out}");
        assert!(dir.join("land-cli.sh").exists() && !dir.join("retired/land-cli.sh").exists(), "a dry retire moves nothing");
    }
    let applied = praxis(t.path(), &["retire", "--apply"]);
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(String::from_utf8_lossy(&applied.stdout).starts_with("retired "), "{}", text(&applied));
    assert!(!dir.join("land-cli.sh").exists());
    assert_eq!(fs::read_to_string(dir.join("retired/land-cli.sh")).unwrap(), body, "moved, never deleted");
    let again = praxis(t.path(), &["retire", "--apply"]);
    assert_eq!(String::from_utf8_lossy(&again.stdout).trim(), "No imported script is waiting to be retired.", "{}", text(&again));
    let both = praxis(t.path(), &["retire", "--apply", "--dry-run"]);
    assert!(!both.status.success(), "{}", text(&both));
}

/// A stand-in for chitin that records what it was asked (`<home>/chitin-asked`) and succeeds; never the real one.
fn fake_chitin(home: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let p = home.join("fake-chitin");
    fs::write(&p, format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\necho \"queued 0123456789ab: waits for bobby's signature (fake); see: chitin pending --as bobby\"\n", home.join("chitin-asked").display())).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p.to_string_lossy().to_string()
}

fn praxis_with_chitin(home: &Path, args: &[&str]) -> Output {
    cmd(home).args(args).env("PRAXIS_CHITIN", fake_chitin(home)).output().unwrap()
}

#[test]
fn capabilities_lists_the_verbs_the_wrappers_hand_over_to() {
    let t = tempfile::tempdir().unwrap();
    let o = praxis(t.path(), &["capabilities"]);
    assert!(o.status.success(), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.first(), Some(&"praxis capabilities 1"), "{out}");
    for verb in ["start-script", "fleet-run", "run", "runs", "follow", "stop"] {
        assert!(lines.contains(&verb), "{verb}: {out}");
    }
}

#[test]
fn start_script_is_start_run_dry_by_default_signed_and_started_detached_under_its_declared_name() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let script = t.path().join("LAND-thing-2026-12-10.sh");
    let marker = t.path().join("ran");
    fs::write(&script, format!("#!/bin/sh\n# job: land/thing\nfor a in \"$@\"; do echo \"arg=$a\"; done\necho x > '{}'\n", marker.display())).unwrap();
    let s = script.to_string_lossy().to_string();
    let asked = t.path().join("chitin-asked");

    // Dry by default: queued under its declared name with its arguments (a --json after the script is the script's),
    // Bobby's signature asked for over chitin, and nothing run; the last line applies it.
    let dry = praxis_with_chitin(t.path(), &["start-script", "--asker", "seat-a", &s, "--json", "two words"]);
    let err = String::from_utf8_lossy(&dry.stderr).to_string();
    assert!(!dry.status.success(), "a job without a dry mode is not run dry: {}", text(&dry));
    assert!(err.contains("queued job ") && err.contains(" for land/thing") && err.contains("queued intent 0123456789ab for Bobby"), "{err}");
    // Every printed error is one line (main.rs:455), so the apply line ends the last line rather than being it.
    let last = err.trim_end().lines().last().unwrap_or_default();
    assert!(last.starts_with("praxis: ") && last.ends_with(", then apply with: praxis run land/thing --apply"), "{err}");
    assert!(!marker.exists(), "a dry start ran the script");
    assert!(fs::read_to_string(&asked).unwrap().contains("praxis-job: "), "the signature was asked for");
    let shown: serde_json::Value = serde_json::from_slice(&praxis(t.path(), &["show", "land/thing", "--json"]).stdout).unwrap();
    let id = shown["job"]["id"].as_str().unwrap().to_string();
    assert_eq!(shown["job"]["manifest"]["args"], serde_json::json!(["--json", "two words"]), "{shown}");
    assert_eq!(shown["state"], "waiting");

    // Unsigned, an apply is refused, and the same script and arguments reuse the job without asking again.
    fs::remove_file(&asked).unwrap();
    let unsigned = praxis_with_chitin(t.path(), &["start-script", "--asker", "seat-a", &s, "--apply", "--json", "two words"]);
    let err = String::from_utf8_lossy(&unsigned.stderr).to_string();
    assert!(!unsigned.status.success() && err.contains(&format!("job {id} for land/thing, already queued")) && err.contains("NOT-APPROVED"), "{err}");
    assert!(!asked.exists() && !marker.exists());

    // Another script declaring the same name is a duplicate while this one is open.
    let other = t.path().join("other.sh");
    fs::write(&other, "#!/bin/sh\n# job: land/thing\necho other\n").unwrap();
    let dup = praxis(t.path(), &["start-script", "--asker", "seat-a", &other.to_string_lossy(), "--no-chitin"]);
    assert!(!dup.status.success() && text(&dup).contains("refused: land/thing is also held by open job"), "{}", text(&dup));

    // Signed, the apply starts it detached: one line with its name and run id, logged, with its arguments.
    sign_apply(t.path(), &id, shown["digest"].as_str().unwrap());
    let applied = praxis(t.path(), &["start-script", "--asker", "seat-a", "--no-chitin", &s, "--apply", "--no-report", "--json", "two words"]);
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(String::from_utf8_lossy(&applied.stderr).contains("signed: an apply starts it"), "{}", text(&applied));
    let stdout = String::from_utf8_lossy(&applied.stdout).to_string();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(stdout.starts_with("started land/thing, run ") && stdout.contains(".log"), "{stdout}");
    assert_eq!(wait_for_end(t.path(), &id), "done");
    let rid = stdout.split("run ").nth(1).unwrap().split(',').next().unwrap();
    let log = fs::read_to_string(t.path().join("state/runs").join(format!("{rid}.log"))).unwrap();
    assert!(log.contains("arg=--json") && log.contains("arg=two words"), "the signed arguments reach the script: {log}");
    assert!(marker.exists());
    assert!(script.exists(), "a start never moves the script");
}

#[test]
fn fleet_run_through_praxis_imports_pending_lists_shows_asks_and_applies_once_signed() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let fr = t.path().join("fleet-run");
    fs::create_dir_all(fr.join("pending")).unwrap();
    let marker = t.path().join("ran");
    fs::write(fr.join("pending/tidy-up.sh"), format!("# title: tidy the thing\n# from: seat-a\necho x > '{}'\n", marker.display())).unwrap();
    let fleet = |args: &[&str]| cmd(t.path()).arg("fleet-run").args(args).env("FLEET_RUN_DIR", &fr).env("PRAXIS_CHITIN", fake_chitin(t.path())).output().unwrap();

    let list = fleet(&[]);
    assert!(list.status.success(), "{}", text(&list));
    assert!(String::from_utf8_lossy(&list.stdout).contains("tidy the thing"), "{}", text(&list));
    assert!(String::from_utf8_lossy(&list.stderr).contains("imported tidy-up as job "), "{}", text(&list));
    let again = fleet(&[]);
    assert!(!String::from_utf8_lossy(&again.stderr).contains("imported"), "again imports nothing: {}", text(&again));

    let show = fleet(&["show", "tidy-up"]);
    assert!(show.status.success() && String::from_utf8_lossy(&show.stdout).contains("echo x >"), "{}", text(&show));

    let review = fleet(&["tidy-up"]);
    let err = String::from_utf8_lossy(&review.stderr).to_string();
    assert!(String::from_utf8_lossy(&review.stdout).contains("echo x >"), "the review first: {}", text(&review));
    assert!(err.contains("queued intent 0123456789ab for Bobby") && err.trim_end().ends_with("--apply"), "{err}");
    assert!(!marker.exists(), "fleet-run <id> runs nothing until it is signed and applied");

    let shown: serde_json::Value = serde_json::from_slice(&praxis(t.path(), &["show", "tidy-up", "--json"]).stdout).unwrap();
    let id = shown["job"]["id"].as_str().unwrap().to_string();
    sign_apply(t.path(), &id, shown["digest"].as_str().unwrap());
    let yes = fleet(&["tidy-up", "--yes"]);
    assert!(yes.status.success() && String::from_utf8_lossy(&yes.stdout).starts_with("started tidy-up, run "), "{}", text(&yes));
    assert_eq!(wait_for_end(t.path(), &id), "done");
    assert!(marker.exists());
}

#[test]
fn starting_a_running_name_again_is_refused_with_the_live_runs_status_line() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let script = t.path().join("busy.sh");
    fs::write(&script, format!("#!/bin/sh\n# job: land/busy\necho 'step one: waiting on CI'\n'{}' 3\necho finished\n", real_sleep())).unwrap();
    let s = script.to_string_lossy().to_string();
    assert!(praxis(t.path(), &["start-script", "--asker", "seat-a", &s, "--no-chitin"]).stdout.is_empty(), "the dry start queues it");
    let shown: serde_json::Value = serde_json::from_slice(&praxis(t.path(), &["show", "land/busy", "--json"]).stdout).unwrap();
    let id = shown["job"]["id"].as_str().unwrap().to_string();
    sign_apply(t.path(), &id, shown["digest"].as_str().unwrap());
    let started = praxis(t.path(), &["start-script", "--asker", "seat-a", &s, "--apply", "--no-report"]);
    assert!(started.status.success(), "{}", text(&started));
    let stdout = String::from_utf8_lossy(&started.stdout).to_string();
    let rid = stdout.split("run ").nth(1).unwrap().split(',').next().unwrap().to_string();
    let log = t.path().join("state/runs").join(format!("{rid}.log"));
    let until = Instant::now() + Duration::from_secs(10);
    while !fs::read_to_string(&log).unwrap_or_default().contains("step one") && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let now = format!("; now: land/busy: running, apply, on unannounced (session), run {rid}; last line: step one: waiting on CI");

    // The same start again (Bobby re-ran his --apply line): refused, and the refusal says where the run is.
    let again = praxis(t.path(), &["start-script", "--asker", "seat-a", &s, "--apply", "--no-report"]);
    let err = String::from_utf8_lossy(&again.stderr).to_string();
    assert!(!again.status.success() && err.contains("refused: land/busy is already running") && err.contains(&now), "{err}");
    // So does the run gate, asked directly.
    let gate = praxis(t.path(), &["run", "land/busy", "--apply", "--no-report"]);
    let err = String::from_utf8_lossy(&gate.stderr).to_string();
    assert!(!gate.status.success() && err.contains(&format!("job {id} is already running")) && err.contains(&now), "{err}");
    assert_eq!(wait_for_end(t.path(), &id), "done");
}

/// `praxis show`, the real binary (Codex on 1b7c899, main.rs:1046, class 7: the old test never ran `show`). A signed job
/// reads signed, not started; every start verb it prints is the one that starts it; nothing says it waits for its sign.
/// A dry sign on a job with no dry mode reads as not holding and names no run; once applied, the sign reads used.
#[test]
fn show_prints_a_signed_job_as_signed_not_started_naming_the_start_that_takes_it() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let id = queue_signed(t.path(), "show/signed", "echo shown\n", &[]);
    let id = id.as_str();
    let json = |args: &[&str]| -> serde_json::Value {
        let o = praxis(t.path(), args);
        assert!(o.status.success(), "{}", text(&o));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let shown = praxis(t.path(), &["show", id]);
    assert!(shown.status.success(), "{}", text(&shown));
    let out = String::from_utf8_lossy(&shown.stdout).to_string();
    let apply = format!("`praxis run {id} --apply`");
    let sign_line = out.lines().find(|l| l.starts_with("sign: signed at")).unwrap_or_else(|| panic!("no sign line: {out}"));
    assert!(sign_line.contains("not started") && sign_line.contains(&apply), "{sign_line}");
    assert!(out.lines().any(|l| l.contains("starts") && l.contains(&apply)), "the review's starts row names the same start: {out}");
    assert!(!out.contains("praxis resume") && !out.contains("serve-starts") && !out.contains(&format!("`praxis run {id}` (dry)")), "no other start is named: {out}");
    for l in out.lines() {
        let low = l.to_lowercase();
        assert!(!low.contains("waiting for") && !low.contains("waits for") && !low.contains("awaiting") && !l.starts_with("sign: http"), "{l}");
    }
    assert_eq!(json(&["show", id, "--json"])["sign_state"], "signed-not-started");

    // A dry sign on a job with no dry mode: `praxis run` refuses it, so show says it does not hold and names no run.
    let dry_id = {
        let file = t.path().join("dry.sh");
        fs::write(&file, "echo dry\n").unwrap();
        let q = json(&["queue", "--json", "--name", "show/dry", "--title", "t", "--why", "because", "--asker", "seat-a", "--kind", "legacy-script", "--boundary", "session", "--reason", "test", "--effect", "prints", "--undo", "nothing to undo", "--no-chitin", file.to_str().unwrap()]);
        let id = q["id"].as_str().unwrap().to_string();
        let sign = serde_json::json!({ "id": "bbccddeeff00", "as": "bobby", "to": "seat-a", "text": format!("praxis-job: {id}\npraxis-digest: sha256:{}\npraxis-mode: dry\npraxis-start: uid {}\n", q["digest"].as_str().unwrap(), praxis::approval::own_uid()), "signed": { "at": praxis::clock::iso(praxis::clock::now_secs()), "verifier": "webauthn" }, "delivery": { "outcome": "written" }, "closed": null });
        fs::write(t.path().join("chitin-jobs/bbccddeeff00.json"), sign.to_string()).unwrap();
        id
    };
    let dry_id = dry_id.as_str();
    let dry = json(&["show", dry_id, "--json"]);
    assert_eq!(dry["sign_state"], "does-not-hold", "{dry}");
    let line = dry["sign_line"].as_str().unwrap();
    assert!(line.contains("declares no dry mode") && !line.contains("praxis run"), "{line}");
    let ran = praxis(t.path(), &["run", dry_id, "--no-report"]);
    assert!(!ran.status.success() && text(&ran).contains("declares no dry mode"), "{}", text(&ran));

    // Applied: the sign reads used.
    let applied = praxis(t.path(), &["run", id, "--apply", "--no-report"]);
    assert!(applied.status.success(), "{}", text(&applied));
    assert_eq!(wait_for_end(t.path(), &id), "done");
    assert_eq!(json(&["show", id, "--json"])["sign_state"], "used");
}

#[test]
fn start_script_with_no_asking_seat_refuses_before_anything_is_journaled() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let script = t.path().join("thing.sh");
    fs::write(&script, "#!/bin/sh\n# job: land/thing\necho x\n").unwrap();
    // No --asker and no CHITIN_TITLE (cmd clears the environment): refused, nothing queued, chitin never asked.
    let out = praxis_with_chitin(t.path(), &["start-script", &script.to_string_lossy()]);
    assert!(!out.status.success() && text(&out).contains("no asking seat") && text(&out).contains("never falls back to bobby"), "{}", text(&out));
    assert!(!t.path().join("chitin-asked").exists(), "chitin was asked");
    assert!(!praxis(t.path(), &["show", "land/thing"]).status.success(), "a job was journaled");
    // With CHITIN_TITLE set, the seat asks.
    let out = cmd(t.path()).args(["start-script", &script.to_string_lossy()]).env("PRAXIS_CHITIN", fake_chitin(t.path())).env("CHITIN_TITLE", "seat-a").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("queued intent 0123456789ab"), "{}", text(&out));
}

#[test]
fn retire_with_no_seat_refuses_and_never_records_bobby() {
    let t = tempfile::tempdir().unwrap();
    // No --by and no CHITIN_TITLE (cmd clears the environment): refused before the journal is read.
    let out = praxis(t.path(), &["retire", "some/job", "--reason", "done"]);
    assert!(!out.status.success() && text(&out).contains("no asking seat: pass --by SEAT"), "{}", text(&out));
}

#[test]
fn no_verb_takes_bobby_as_the_seat_that_asks_or_acts() {
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let refused = |out: Output| {
        assert!(!out.status.success() && text(&out).contains("bobby is the signer"), "{}", text(&out));
    };
    refused(praxis_as(t.path(), "seat-a", &["retire", "some/job", "--reason", "done", "--by", "bobby"]));
    refused(praxis_as(t.path(), "bobby", &["retire", "some/job", "--reason", "done"]));
    refused(praxis(t.path(), &["sitting", "new", "--title", "t", "--asker", "bobby"]));
    refused(praxis(t.path(), &["sync-node", "n", "--say", "push", "--to", "seat-b", "--as", "bobby"]));
    // queue reads its script before it checks the asker, and a nix build has no /bin/echo: the script is this test's own file.
    let script = t.path().join("thing.sh");
    fs::write(&script, "#!/bin/sh\n# job: land/thing\necho x\n").unwrap();
    refused(praxis(t.path(), &["queue", "--name", "land/x", "--title", "t", "--why", "w", "--asker", "bobby", "--kind", "legacy-script", "--boundary", "session", "--reason", "r", "--effect", "e", "--undo", "u", "--no-chitin", &script.to_string_lossy()]));
    refused(praxis_with_chitin(t.path(), &["start-script", "--asker", "bobby", &script.to_string_lossy()]));
    assert!(!t.path().join("chitin-asked").exists(), "chitin was asked");
}

#[test]
fn a_spooled_say_is_not_reported_as_a_queued_sign() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    name_spec(t.path());
    let script = t.path().join("thing.sh");
    fs::write(&script, "#!/bin/sh\n# job: land/thing\necho x\n").unwrap();
    let spool = t.path().join("spooling-chitin");
    fs::write(&spool, "#!/bin/sh\necho 'queued msg-3f2a'\n").unwrap();
    fs::set_permissions(&spool, fs::Permissions::from_mode(0o755)).unwrap();
    let out = cmd(t.path()).args(["start-script", "--asker", "seat-a", &script.to_string_lossy()]).env("PRAXIS_CHITIN", &spool).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("chitin did not take the request") && err.contains("queued no waiting intent for bobby") && !err.contains("queued intent"), "{err}");
}
