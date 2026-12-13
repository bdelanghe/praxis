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
use serde_json::Value;
use std::path::{Path, PathBuf};

/// `$RUNS_DIR`, else `~/.local/state/runs`: where start-run.sh and runs.sh keep their run records.
pub fn runs_dir(home: &str) -> PathBuf {
    std::env::var("RUNS_DIR").map(PathBuf::from).unwrap_or_else(|_| Path::new(home).join(".local/state/runs"))
}

/// A runner record's name: `.name`; else, for a script that keeps its own record, start-run's `names/<pid>`
/// sidecar, but only when it was written within 60 s of the record's start (a pid is reused); else its kind, lowercased.
pub fn record_name(runs: &Path, rec: &Value) -> String {
    if let Some(n) = rec["name"].as_str().filter(|n| !n.is_empty()) {
        return n.to_string();
    }
    if let Some(pid) = rec["pid"].as_u64() {
        let side = runs.join("names").join(pid.to_string());
        let started = rec["started"].as_str().and_then(crate::clock::parse_iso);
        let written = std::fs::metadata(&side).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
        if let (Some(s), Some(w)) = (started, written) {
            if s.abs_diff(w) <= 60 {
                if let Ok(text) = std::fs::read_to_string(&side) {
                    return text.lines().next().unwrap_or("").to_string();
                }
            }
        }
    }
    rec["kind"].as_str().unwrap_or("?").to_lowercase()
}

/// A live runner run of `name`: (record id, pid). Records are read in file-name order (oldest first).
pub fn runner_live(runs: &Path, name: &str) -> Option<(String, u32)> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(runs).ok()?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().map_or(false, |x| x == "json")).collect();
    files.sort();
    files.into_iter().find_map(|f| {
        let rec: Value = serde_json::from_str(&std::fs::read_to_string(&f).ok()?).ok()?;
        if rec["state"] != "running" || record_name(runs, &rec) != name {
            return None;
        }
        let pid = u32::try_from(rec["pid"].as_u64()?).ok()?;
        crate::run::alive(pid).then(|| (f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), pid))
    })
}

/// The one check: a line saying which run of `name` is live, or None. `except` is the asking job's own id
/// (the gate's job; "" from `praxis live`).
pub fn check(snap: &Snapshot, runs: &Path, name: &str, except: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    if let Some(j) = snap.open_named(name).into_iter().find(|o| o.id != except && snap.state_of(&o.id) == State::Running) {
        return Some(format!("a run of {name} is live (praxis job {}); one live run per name", j.id));
    }
    // A registered run with no end whose process still runs, dry ones too: a dry run never sets its job Running.
    if let Some(s) = snap.open_starts().into_iter().find(|s| s.name == name && crate::ops::pid_alive(s.pid)) {
        return Some(format!("a run of {name} is live (praxis run {}, {}); one live run per name", s.id, if s.dry { "dry" } else { "apply" }));
    }
    runner_live(runs, name).map(|(id, pid)| format!("a run of {name} is live (start-run run {id}, pid {pid}); one live run per name"))
}

/// Legacy start-run.sh/job-name.sh records (`$RUNS_DIR/*.json`) as run rows, for `praxis runs` to list beside
/// Praxis's own (`fold::Snapshot::all_run_rows`), marked `source: "start-run"`. A record that does not parse,
/// or names no pid, is skipped; its state is read as `runner_live` reads it, not guessed at from other fields.
pub fn legacy_rows(runs: &Path) -> Vec<RunRow> {
    let Ok(rd) = std::fs::read_dir(runs) else { return vec![] };
    let mut v: Vec<RunRow> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| {
            let id = e.path().file_stem()?.to_string_lossy().into_owned();
            let rec: Value = serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok()?;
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
            Some(RunRow {
                name: record_name(runs, &rec),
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
            })
        })
        .collect();
    v.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    v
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
        assert_eq!(runner_live(&runs, "land/home"), None, "no runs folder: nothing is live");
        let c = waiting_child();
        let pid = c.id();
        record(&runs, "20261210T120000Z-land-home", serde_json::json!({"name": "land/home", "kind": "LAND-home", "pid": pid, "state": "running"}));
        record(&runs, "20261210T110000Z-land-home", serde_json::json!({"name": "land/home", "kind": "LAND-home", "pid": pid, "state": "done"}));
        record(&runs, "20261210T100000Z-post-x", serde_json::json!({"name": "post/x", "kind": "x", "pid": pid, "state": "running"}));
        fs::write(runs.join("notes.txt"), "not a record").unwrap();
        fs::write(runs.join("broken.json"), "{").unwrap();
        assert_eq!(runner_live(&runs, "land/home"), Some(("20261210T120000Z-land-home".to_string(), pid)));
        assert_eq!(runner_live(&runs, "land/other"), None);
        let line = check(&Snapshot::default(), &runs, "land/home", "").unwrap();
        assert!(line.contains("is live") && line.contains("start-run run 20261210T120000Z-land-home") && line.contains(&pid.to_string()), "{line}");
        end(c);
        assert_eq!(runner_live(&runs, "land/home"), None, "a record whose pid has ended is not live (it is stale)");
        assert_eq!(check(&Snapshot::default(), &runs, "land/home", ""), None);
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
        assert_eq!(record_name(&runs, &fresh), "post/reviews");
        record(&runs, "a", fresh);
        assert!(runner_live(&runs, "post/reviews").is_some());
        // a sidecar written long after the record started belongs to another run that reused the pid
        let old = serde_json::json!({"kind": "POST-reviews", "pid": pid, "state": "running", "started": "2020-01-01T00:00:00Z"});
        assert_eq!(record_name(&runs, &old), "post-reviews");
        assert_eq!(record_name(&runs, &serde_json::json!({"name": "land/home", "kind": "K"})), "land/home");
        assert_eq!(record_name(&runs, &serde_json::json!({"name": "", "kind": "K"})), "k");
        assert_eq!(record_name(&runs, &serde_json::json!({})), "?");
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
        let rows = legacy_rows(&runs);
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
