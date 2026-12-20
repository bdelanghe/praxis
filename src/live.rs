//! One live-run check per name, shared by Praxis and the shell runner (start-run.sh) until the runner is retired.
//!
//! A name is live when Praxis's journal has a job of that name Running, or when the runner's records
//! (`$RUNS_DIR`, default `~/.local/state/runs`, `*.json`) hold one with state `running`, that name, and a pid
//! that still runs. The record's name is found as job-name.sh's `job_record_name` finds it, and the pid test is
//! its `job_live_pid`'s `kill -0`.
//!
//! Both sides ask this one check: the run gate (`ops::gate`) refuses on it, and start-run.sh asks
//! `praxis live <name>` before it starts (exit 0 and one line: live; 1: not live; 2: praxis cannot tell).
use crate::fold::{RunRow, Snapshot};
use crate::model::{Boundary, RunState, State};
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// `$RUNS_DIR`, else `~/.local/state/runs`: where start-run.sh and runs.sh keep their run records.
pub fn runs_dir(home: &str) -> PathBuf {
    std::env::var("RUNS_DIR").map(PathBuf::from).unwrap_or_else(|_| Path::new(home).join(".local/state/runs"))
}

/// A runner record's name: `.name`; else, for a script that keeps its own record, start-run's `names/<pid>`
/// sidecar, but only when it was written within 60 s of the record's start (a pid is reused); else its kind, lowercased.
/// No sidecar is the one way to fall back to the kind: a sidecar that is there but cannot be read is an error, since
/// the kind would hide the name a live run holds.
pub fn record_name(runs: &Path, rec: &Value) -> Result<String> {
    if let Some(n) = rec["name"].as_str().filter(|n| !n.is_empty()) {
        return Ok(n.to_string());
    }
    if let Some(pid) = rec["pid"].as_u64() {
        let side = runs.join("names").join(pid.to_string());
        let started = rec["started"].as_str().and_then(crate::clock::parse_iso);
        let written = match std::fs::metadata(&side).and_then(|m| m.modified()) {
            Ok(t) => t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(anyhow!("the start-run name sidecar {} could not be read: {e}", side.display())),
        };
        if let (Some(s), Some(w)) = (started, written) {
            if s.abs_diff(w) <= 60 {
                let text = std::fs::read_to_string(&side).map_err(|e| anyhow!("the start-run name sidecar {} could not be read: {e}", side.display()))?;
                return Ok(text.lines().next().unwrap_or("").to_string());
            }
        }
    }
    Ok(rec["kind"].as_str().unwrap_or("?").to_lowercase())
}

/// Every runner record in `runs` that parses, by file name (oldest first): (record id, record). No runs folder yet
/// reads as none; a folder, entry or record file that cannot be read is an error, never "no such run", so a live run
/// is never hidden by a read error. A file that reads but does not parse is skipped, as before (it is not a record).
fn records(runs: &Path) -> Result<Vec<(String, Value)>> {
    let unreadable = |what: &Path, e: std::io::Error| anyhow!("the start-run records ({}) could not be read: {e}", what.display());
    let rd = match std::fs::read_dir(runs) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(unreadable(runs, e)),
    };
    let mut files = vec![];
    for e in rd {
        let p = e.map_err(|e| unreadable(runs, e))?.path();
        if p.extension().is_some_and(|x| x == "json") {
            files.push(p);
        }
    }
    files.sort();
    let mut out = vec![];
    for f in files {
        let bytes = std::fs::read(&f).map_err(|e| unreadable(&f, e))?;
        if let Ok(rec) = serde_json::from_slice::<Value>(&bytes) {
            out.push((f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), rec));
        }
    }
    Ok(out)
}

/// A live runner run of `name`: (record id, pid). Records are read in file-name order (oldest first). Err when the
/// records cannot be read (`records`): the caller cannot tell, and refuses rather than start a second live run.
pub fn runner_live(runs: &Path, name: &str) -> Result<Option<(String, u32)>> {
    for (id, rec) in records(runs)? {
        if rec["state"] != "running" || record_name(runs, &rec)? != name {
            continue;
        }
        let Some(pid) = rec["pid"].as_u64().and_then(|p| u32::try_from(p).ok()) else { continue };
        if crate::run::alive(pid) {
            return Ok(Some((id, pid)));
        }
    }
    Ok(None)
}

/// The one check: a line saying which run of `name` is live, or None. `except` is the asking job's own id
/// (the gate's job; "" from `praxis live`).
/// Err when the runner's records cannot be read: neither live nor not live, so the gate refuses and `praxis live`
/// exits 2 (cannot tell).
pub fn check(snap: &Snapshot, runs: &Path, name: &str, except: &str) -> Result<Option<String>> {
    if name.is_empty() {
        return Ok(None);
    }
    if let Some(j) = snap.open_named(name).into_iter().find(|o| o.id != except && snap.state_of(&o.id) == State::Running) {
        return Ok(Some(format!("a run of {name} is live (praxis job {}); one live run per name", j.id)));
    }
    // A registered run with no end whose process still runs, dry ones too: a dry run never sets its job Running.
    if let Some(s) = snap.open_starts().into_iter().find(|s| s.name == name && crate::ops::pid_alive(s.pid)) {
        return Ok(Some(format!("a run of {name} is live (praxis run {}, {}); one live run per name", s.id, if s.dry { "dry" } else { "apply" })));
    }
    Ok(runner_live(runs, name)?.map(|(id, pid)| format!("a run of {name} is live (start-run run {id}, pid {pid}); one live run per name")))
}

/// Legacy start-run.sh/job-name.sh records (`$RUNS_DIR/*.json`) as run rows, for `praxis runs` to list beside
/// Praxis's own (`fold::Snapshot::all_run_rows`), marked `source: "start-run"`. A record that does not parse,
/// or names no pid, is skipped; its state is read as `runner_live` reads it, not guessed at from other fields.
pub fn legacy_rows(runs: &Path) -> Result<Vec<RunRow>> {
    let mut v = vec![];
    for (id, rec) in records(runs)? {
        let pid = rec["pid"].as_u64().and_then(|p| u32::try_from(p).ok());
        let running = rec["state"] == "running" && pid.is_some_and(|p| crate::run::alive(p));
        let state = match rec["state"].as_str().unwrap_or("") {
            _ if running => RunState::Running,
            "running" => RunState::Stale, // recorded running, but its pid no longer runs
            "stopped" => RunState::Stopped,
            "killed" => RunState::Killed,
            _ => RunState::Done, // "done", or an unrecognized value: it is not still running
        };
        let started_at = rec["started"].as_str().unwrap_or_default().to_string();
        v.push(RunRow {
            name: record_name(runs, &rec)?,
            id,
            job: String::new(),
            state,
            dry: rec["mode"].as_str() == Some("dry"),
            node: String::new(),
            // start-run.sh ran directly in Bobby's own session, uncontained: the nearest boundary that names.
            boundary: Boundary::Session,
            owner: rec["owner"].as_str().unwrap_or_default().to_string(),
            pid,
            started_at,
            ended_at: (!running).then(|| rec["last_update"].as_str().unwrap_or_default().to_string()),
            exit: rec["exit_code"].as_i64().and_then(|x| i32::try_from(x).ok()),
            log: rec["log"].as_str().unwrap_or_default().to_string(),
            last_line: rec["reason"].as_str().unwrap_or_default().to_string(),
            source: "start-run".into(),
        });
    }
    v.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    Ok(v)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::fs;
    use std::process::{Child, Command, Stdio};

    /// A real process that waits until it is killed (it reads a stdin nothing writes to), for its pid.
    pub fn waiting_child() -> Child {
        Command::new("/bin/sh").args(["-c", "read x"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap()
    }

    /// Ends the child and reaps it, so its pid no longer runs.
    pub fn end(mut c: Child) {
        c.kill().unwrap();
        c.wait().unwrap();
    }

    /// A runner record as start-run.sh writes one (only the fields the check reads, plus kind).
    pub fn record(runs: &Path, id: &str, v: Value) {
        fs::create_dir_all(runs).unwrap();
        fs::write(runs.join(format!("{id}.json")), v.to_string()).unwrap();
    }

    #[test]
    fn a_running_start_run_record_with_a_live_pid_holds_its_name() {
        let t = tempfile::tempdir().unwrap();
        let runs = t.path().join("runs");
        assert_eq!(runner_live(&runs, "land/home").unwrap(), None, "no runs folder: nothing is live");
        let c = waiting_child();
        let pid = c.id();
        record(&runs, "20261210T120000Z-land-home", serde_json::json!({"name": "land/home", "kind": "LAND-home", "pid": pid, "state": "running"}));
        record(&runs, "20261210T110000Z-land-home", serde_json::json!({"name": "land/home", "kind": "LAND-home", "pid": pid, "state": "done"}));
        record(&runs, "20261210T100000Z-post-x", serde_json::json!({"name": "post/x", "kind": "x", "pid": pid, "state": "running"}));
        fs::write(runs.join("notes.txt"), "not a record").unwrap();
        fs::write(runs.join("broken.json"), "{").unwrap();
        assert_eq!(runner_live(&runs, "land/home").unwrap(), Some(("20261210T120000Z-land-home".to_string(), pid)));
        assert_eq!(runner_live(&runs, "land/other").unwrap(), None);
        let line = check(&Snapshot::default(), &runs, "land/home", "").unwrap().unwrap();
        assert!(line.contains("is live") && line.contains("start-run run 20261210T120000Z-land-home") && line.contains(&pid.to_string()), "{line}");
        end(c);
        assert_eq!(runner_live(&runs, "land/home").unwrap(), None, "a record whose pid has ended is not live (it is stale)");
        assert_eq!(check(&Snapshot::default(), &runs, "land/home", "").unwrap(), None);
    }

    #[test]
    fn a_record_without_a_name_is_named_by_its_fresh_sidecar_else_its_kind() {
        let t = tempfile::tempdir().unwrap();
        let runs = t.path().join("runs");
        let c = waiting_child();
        let pid = c.id();
        fs::create_dir_all(runs.join("names")).unwrap();
        fs::write(runs.join("names").join(pid.to_string()), "post/reviews\n/x/POST-reviews.sh\n").unwrap();
        let fresh = serde_json::json!({"kind": "POST-reviews", "pid": pid, "state": "running", "started": crate::clock::now_iso()});
        assert_eq!(record_name(&runs, &fresh).unwrap(), "post/reviews");
        record(&runs, "a", fresh);
        assert!(runner_live(&runs, "post/reviews").unwrap().is_some());
        // a sidecar written long after the record started belongs to another run that reused the pid
        let old = serde_json::json!({"kind": "POST-reviews", "pid": pid, "state": "running", "started": "2020-01-01T00:00:00Z"});
        assert_eq!(record_name(&runs, &old).unwrap(), "post-reviews");
        assert_eq!(record_name(&runs, &serde_json::json!({"name": "land/home", "kind": "K"})).unwrap(), "land/home");
        assert_eq!(record_name(&runs, &serde_json::json!({"name": "", "kind": "K"})).unwrap(), "k");
        assert_eq!(record_name(&runs, &serde_json::json!({})).unwrap(), "?");
        end(c);
    }

    /// Codex on praxis#59 66c9557 (class "read error becomes absence"): a runs folder or record that cannot be read
    /// was "no such run", so the gate could start a second live run of a name. Now it is an error: the gate refuses,
    /// `praxis live` cannot tell (exit 2), and `praxis runs` says why instead of leaving the run out.
    #[test]
    fn unreadable_start_run_records_are_an_error_not_no_run() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let runs = t.path().join("runs");
        fs::write(&runs, "a file where the folder should be").unwrap();
        let e = runner_live(&runs, "land/home").unwrap_err().to_string();
        assert!(e.contains("the start-run records") && e.contains("could not be read"), "{e}");
        assert!(check(&Snapshot::default(), &runs, "land/home", "").is_err() && legacy_rows(&runs).is_err());
        let runs = t.path().join("runs2");
        let c = waiting_child();
        record(&runs, "20261210T120000Z-land-home", serde_json::json!({"name": "land/home", "pid": c.id(), "state": "running"}));
        let f = runs.join("20261210T120000Z-land-home.json");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads a mode-000 file; CI's build user does not. The folder case above holds either way.
        if fs::read(&f).is_err() {
            assert!(runner_live(&runs, "land/home").unwrap_err().to_string().contains("20261210T120000Z-land-home.json"));
            assert!(legacy_rows(&runs).is_err());
        }
        end(c);
    }

    #[test]
    fn legacy_rows_reads_start_run_records_newest_first_and_skips_junk() {
        let t = tempfile::tempdir().unwrap();
        let runs = t.path().join("runs");
        let c = waiting_child();
        let pid = c.id();
        record(&runs, "20261210T120000Z-land-home", serde_json::json!({"name": "land/home", "kind": "LAND-home", "pid": pid, "state": "running", "started": "2026-12-10T12:00:00Z", "owner": "seat-a", "mode": "apply", "log": "/x/log"}));
        record(&runs, "20261209T090000Z-post-reviews", serde_json::json!({"name": "post/reviews", "kind": "POST-reviews", "pid": 999_999, "state": "done", "started": "2026-12-09T09:00:00Z", "last_update": "2026-12-09T09:05:00Z", "exit_code": 1, "reason": "script exited 1"}));
        fs::write(runs.join("notes.txt"), "not a record").unwrap();
        fs::write(runs.join("broken.json"), "{").unwrap();
        let rows = legacy_rows(&runs).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.source == "start-run"));
        assert_eq!(rows[0].id, "20261210T120000Z-land-home");
        assert_eq!(rows[0].name, "land/home");
        assert_eq!(rows[0].state, RunState::Running);
        assert_eq!(rows[0].ended_at, None);
        assert_eq!(rows[1].id, "20261209T090000Z-post-reviews");
        assert_eq!(rows[1].state, RunState::Done);
        assert_eq!(rows[1].exit, Some(1));
        assert_eq!(rows[1].last_line, "script exited 1");
        end(c);
    }

    #[test]
    fn alive_is_true_for_a_running_pid_only() {
        let c = waiting_child();
        let pid = c.id();
        assert!(crate::run::alive(pid));
        end(c);
        assert!(!crate::run::alive(pid));
        assert!(!crate::run::alive(0), "pid 0 is a process group, not a run");
        assert!(!crate::run::alive(u32::MAX));
    }
}
