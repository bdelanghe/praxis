//! Spawn a job and record what happened. Backends other than `none`/`session` are refused, never
//! quietly run looser (PLAN slices e and f are not built yet).
use crate::clock;
use crate::digest::sha256_hex;
use crate::env::{build_env, env_digest};
use crate::model::{Boundary, Job, Run};
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const DEFAULT_INTERPRETER: &str = "/bin/bash";

pub struct RunRequest<'a> {
    pub job: &'a Job,
    pub script: &'a [u8],
    pub caller_env: &'a BTreeMap<String, String>,
    pub inputs: &'a BTreeMap<String, String>,
    pub work_dir: &'a Path,
    pub interpreter: &'a str,
    pub approval: Option<String>,
}

pub struct Outcome {
    pub run: Run,
    /// NDJSON: one {"stream":"out"|"err","line":"..."} per line. Its sha256 is the Run's output_digest.
    pub log: Vec<u8>,
}

/// Checks everything that can be checked before anything runs. Err means nothing was started.
pub fn preflight(req: &RunRequest) -> Result<()> {
    let job = req.job;
    job.validate().map_err(|e| anyhow!("job {} no longer validates: {e}", job.id))?;
    let want = job.script_sha256.as_deref().ok_or_else(|| anyhow!("job {} is a hands step: it has no script to run", job.id))?;
    let got = sha256_hex(req.script);
    if got != want {
        bail!("script hash changed since review: reviewed {want}, have {got}");
    }
    match job.manifest.boundary {
        Boundary::Session | Boundary::None => {}
        b => bail!("boundary {} is not built yet; refusing rather than run job {} in a looser place", b.as_str(), job.id),
    }
    if !job.manifest.secrets.is_empty() {
        bail!("secret injection is not built yet; refusing job {} that names secrets {:?}", job.id, job.manifest.secrets);
    }
    for spec in &job.manifest.inputs {
        let v = req.inputs.get(&spec.name).ok_or_else(|| anyhow!("input {} is required", spec.name))?;
        spec.check(v).map_err(|e| anyhow!(e))?;
    }
    if let Some(extra) = req.inputs.keys().find(|k| !job.manifest.inputs.iter().any(|s| &s.name == *k)) {
        bail!("input {extra} is not declared by this job");
    }
    Ok(())
}

fn log_line(stream: &str, bytes: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    let mut l = serde_json::to_vec(&serde_json::json!({ "stream": stream, "line": text.trim_end_matches(['\n', '\r']) })).expect("json");
    l.push(b'\n');
    l
}

pub fn execute(req: &RunRequest, on_line: &mut dyn FnMut(&str, &str)) -> Result<Outcome> {
    preflight(req)?;
    let job = req.job;
    let m = &job.manifest;
    let env = build_env(m, req.caller_env, req.inputs);
    let digest = env_digest(&env);
    let started_at = clock::now_iso();
    let started = Instant::now();
    let rid = sha256_hex(format!("{}|{}|{}", job.id, started_at, std::process::id()).as_bytes())[..12].to_string();

    let script_path = req.work_dir.join(format!("praxis-{}-{}.sh", job.id, std::process::id()));
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o700).open(&script_path)?;
        f.write_all(req.script)?;
    }
    let cwd = env.get("HOME").filter(|h| Path::new(h).is_dir()).map(Path::new).unwrap_or(req.work_dir);
    let mut log: Vec<u8> = vec![];
    let mut lines = 0u64;

    let spawned = Command::new(req.interpreter).arg(&script_path).env_clear().envs(&env).current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            std::fs::remove_file(&script_path).ok();
            let summary = format!("could not start {} for job {}: {e} (PATH was {})", req.interpreter, job.id, env.get("PATH").map_or("", String::as_str));
            return Ok(Outcome { run: Run { id: rid, job: job.id.clone(), started_at, ended_at: clock::now_iso(), exit: None, signal: None, spawn_error: Some(e.to_string()), boundary_used: m.boundary, env_digest: digest, output_digest: sha256_hex(&log), output_bytes: 0, approval: req.approval.clone(), summary }, log });
        }
    };

    let (tx, rx) = mpsc::channel::<(&'static str, Vec<u8>)>();
    let mut readers = vec![];
    for (name, pipe) in [("out", child.stdout.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>)), ("err", child.stderr.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>))] {
        if let Some(p) = pipe {
            let tx = tx.clone();
            readers.push(std::thread::spawn(move || {
                let mut r = BufReader::new(p);
                let mut buf = vec![];
                while let Ok(n) = r.read_until(b'\n', &mut buf) {
                    if n == 0 || tx.send((name, std::mem::take(&mut buf))).is_err() {
                        break;
                    }
                }
            }));
        }
    }
    drop(tx);

    let deadline = Duration::from_secs(m.timeout_secs);
    let mut timed_out = false;
    let mut status = None;
    let mut exited_at: Option<Instant> = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok((stream, bytes)) => {
                lines += 1;
                on_line(stream, String::from_utf8_lossy(&bytes).trim_end_matches(['\n', '\r']));
                log.extend(log_line(stream, &bytes));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_millis(20)),
        }
        if status.is_none() {
            status = child.try_wait()?;
            if status.is_some() {
                exited_at = Some(Instant::now());
            } else if started.elapsed() > deadline && !timed_out {
                timed_out = true;
                child.kill().ok();
            }
        }
        // Done when the child is gone and the pipes closed; a grandchild holding a pipe open gets 2s of grace.
        if let Some(t) = exited_at {
            // (anything still queued is collected by the drain below)
            if readers.iter().all(|r| r.is_finished()) || t.elapsed() > Duration::from_secs(2) {
                break;
            }
        }
    }
    while let Ok((stream, bytes)) = rx.try_recv() {
        lines += 1;
        on_line(stream, String::from_utf8_lossy(&bytes).trim_end_matches(['\n', '\r']));
        log.extend(log_line(stream, &bytes));
    }
    std::fs::remove_file(&script_path).ok();
    let status = status.expect("loop exits only after the child exited");
    let (exit, signal) = (status.code(), status.signal());
    let nothing = if lines == 0 { " (no output at all)" } else { "" };
    let summary = if timed_out {
        format!("timed out after {}s and was killed; {lines} lines of output{nothing}", m.timeout_secs)
    } else if let Some(s) = signal {
        format!("killed by signal {s}; {lines} lines of output{nothing}")
    } else {
        format!("exit {}; {lines} lines of output{nothing}", exit.unwrap_or(-1))
    };
    Ok(Outcome { run: Run { id: rid, job: job.id.clone(), started_at, ended_at: clock::now_iso(), exit, signal, spawn_error: None, boundary_used: m.boundary, env_digest: digest, output_digest: sha256_hex(&log), output_bytes: log.len() as u64, approval: req.approval.clone(), summary }, log })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{InputKind, InputSpec, Manifest};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// A session-boundary job whose PATH is a temp dir of fake tools, run under /bin/sh.
    fn setup(script: &str, tools: &[(&str, &str)]) -> (tempfile::TempDir, Job, Vec<u8>, BTreeMap<String, String>) {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        for (name, body) in tools {
            let p = bin.join(name);
            fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let m = Manifest { boundary: Boundary::Session, reason: Some("test".into()), flake: None, path: vec![bin.to_string_lossy().into()], vars: BTreeMap::new(), network: false, mounts: vec![], secrets: vec![], inputs: vec![], effect: "e".into(), undo: Some("u".into()), undo_script_sha256: None, timeout_secs: 10 };
        let bytes = script.as_bytes().to_vec();
        let job = Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "seat-a".into(), kind: "legacy-script".into(), created_at: "x".into(), script_sha256: Some(sha256_hex(&bytes)), hands: None, manifest: m, sitting: None, supersedes: None };
        let caller: BTreeMap<String, String> = [("HOME", t.path().to_str().unwrap()), ("USER", "u"), ("PATH", "")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        (t, job, bytes, caller)
    }
    fn go(t: &tempfile::TempDir, job: &Job, bytes: &[u8], caller: &BTreeMap<String, String>, inputs: &BTreeMap<String, String>) -> Result<Outcome> {
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        execute(&RunRequest { job, script: bytes, caller_env: caller, inputs, work_dir: &work, interpreter: "/bin/sh", approval: None }, &mut |_, _| {})
    }

    #[test]
    fn tools_resolve_from_the_manifest_path_even_when_the_caller_has_no_path() {
        // The 2026-11-07 failure: launched from Basis with no login PATH, `gh` and `chitin` were not found.
        let (t, job, bytes, caller) = setup("gh version; chitin say hi; echo \"PATH=$PATH\"", &[("gh", "echo gh-ok"), ("chitin", "echo chitin-ok \"$@\"")]);
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert_eq!(o.run.exit, Some(0), "{}", String::from_utf8_lossy(&o.log));
        let log = String::from_utf8_lossy(&o.log).to_string();
        assert!(log.contains("gh-ok") && log.contains("chitin-ok say hi"), "{log}");
        assert!(log.contains(&format!("PATH={}", job.manifest.path[0])), "PATH inside is exactly the manifest's: {log}");
    }

    #[test]
    fn a_missing_tool_is_a_recorded_failure_with_words_not_an_empty_one() {
        let (t, job, bytes, caller) = setup("nosuchtool --flag", &[]);
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert_eq!(o.run.exit, Some(127));
        assert!(!o.run.summary.is_empty() && o.run.summary.contains("exit 127"));
        assert!(String::from_utf8_lossy(&o.log).contains("nosuchtool"), "the shell's own complaint is kept");
    }

    #[test]
    fn silence_is_still_described() {
        let (t, job, bytes, caller) = setup("exit 3", &[]);
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert_eq!(o.run.exit, Some(3));
        assert_eq!(o.run.summary, "exit 3; 0 lines of output (no output at all)");
        assert_eq!(o.run.output_digest, sha256_hex(&o.log));
    }

    #[test]
    fn a_spawn_failure_is_a_run_with_a_reason() {
        let (t, job, bytes, caller) = setup("true", &[]);
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let o = execute(&RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/no/such/interpreter", approval: None }, &mut |_, _| {}).unwrap();
        assert!(o.run.spawn_error.is_some() && o.run.exit.is_none() && !o.run.succeeded());
        assert!(o.run.summary.contains("/no/such/interpreter") && o.run.summary.contains("PATH was"));
    }

    #[test]
    fn a_changed_script_is_refused_before_anything_runs() {
        let (t, job, _bytes, caller) = setup("echo reviewed", &[]);
        let err = go(&t, &job, b"echo swapped", &caller, &BTreeMap::new()).err().unwrap().to_string();
        assert!(err.contains("script hash changed since review"), "{err}");
        assert!(!t.path().join("work").read_dir().map(|mut d| d.next().is_some()).unwrap_or(false), "no script file was even written");
    }

    #[test]
    fn looser_places_and_unbuilt_backends_are_refused_not_downgraded() {
        for b in [Boundary::Sandbox, Boundary::Vm, Boundary::Remote] {
            let (t, mut job, bytes, caller) = setup("echo hi", &[]);
            job.manifest.boundary = b;
            job.manifest.path = vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin".into()];
            let err = go(&t, &job, &bytes, &caller, &BTreeMap::new()).err().unwrap().to_string();
            assert!(err.contains("not built yet"), "{b:?}: {err}");
        }
        let (t, mut job, bytes, caller) = setup("echo hi", &[]);
        job.manifest.secrets = vec!["op-item".into()];
        assert!(go(&t, &job, &bytes, &caller, &BTreeMap::new()).err().unwrap().to_string().contains("secret injection"));
    }

    #[test]
    fn inputs_are_required_typed_and_closed() {
        let (t, mut job, bytes, caller) = setup("echo \"id=$PRAXIS_INPUT_CLIENT_ID\"", &[]);
        job.manifest.inputs = vec![InputSpec { name: "CLIENT_ID".into(), kind: InputKind::Word }];
        assert!(go(&t, &job, &bytes, &caller, &BTreeMap::new()).err().unwrap().to_string().contains("required"));
        let bad: BTreeMap<String, String> = [("CLIENT_ID".to_string(), "x; rm -rf ~".to_string())].into();
        assert!(go(&t, &job, &bytes, &caller, &bad).is_err());
        let extra: BTreeMap<String, String> = [("CLIENT_ID".to_string(), "abc".to_string()), ("OTHER".to_string(), "x".to_string())].into();
        assert!(go(&t, &job, &bytes, &caller, &extra).err().unwrap().to_string().contains("not declared"));
        let ok: BTreeMap<String, String> = [("CLIENT_ID".to_string(), "abc-1".to_string())].into();
        let o = go(&t, &job, &bytes, &caller, &ok).unwrap();
        assert!(String::from_utf8_lossy(&o.log).contains("id=abc-1"));
    }

    #[test]
    fn a_job_cannot_see_the_callers_secrets() {
        let (t, job, bytes, mut caller) = setup("echo \"tok=${OP_SERVICE_ACCOUNT_TOKEN:-unset}\"", &[]);
        caller.insert("OP_SERVICE_ACCOUNT_TOKEN".into(), "hunter2".into());
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        let log = String::from_utf8_lossy(&o.log).to_string();
        assert!(log.contains("tok=unset") && !log.contains("hunter2"), "{log}");
    }

    #[test]
    fn a_timeout_kills_and_says_so() {
        let (t, mut job, _b, caller) = setup("true", &[]);
        let bytes = b"while :; do :; done".to_vec();
        job.script_sha256 = Some(sha256_hex(&bytes));
        job.manifest.timeout_secs = 1;
        let o = go(&t, &job, &bytes, &caller, &BTreeMap::new()).unwrap();
        assert!(o.run.summary.starts_with("timed out after 1s"), "{}", o.run.summary);
        assert!(!o.run.succeeded());
    }

    #[test]
    fn output_streams_while_it_runs_and_is_logged_as_ndjson() {
        let (t, job, bytes, caller) = setup("echo one; echo two >&2; printf 'no newline'", &[]);
        let work = t.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let mut seen = vec![];
        let o = execute(&RunRequest { job: &job, script: &bytes, caller_env: &caller, inputs: &BTreeMap::new(), work_dir: &work, interpreter: "/bin/sh", approval: Some("ap1".into()) }, &mut |s, l| seen.push(format!("{s}:{l}"))).unwrap();
        seen.sort();
        assert_eq!(seen, vec!["err:two", "out:no newline", "out:one"]);
        assert_eq!(o.log.split(|b| *b == b'\n').filter(|l| !l.is_empty()).count(), 3);
        assert_eq!(o.run.approval.as_deref(), Some("ap1"));
        assert_eq!(o.run.boundary_used, Boundary::Session);
    }
}
