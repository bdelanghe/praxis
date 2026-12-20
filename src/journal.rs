//! The local write-ahead record: one append-only events file, content-addressed blobs, a consumed-approvals
//! ledger. Everything in it is a fact; current state is folded from it (`fold`). Facto is the projection
//! (`facto`), so a job queued while facto is down is not lost.
use crate::chitin::Shown;
use crate::digest::sha256_hex;
use crate::model::{Job, Run, RunStart, ScriptImport, ScriptRetirement, Sitting, State};
use crate::report::{ExecutionReport, Node};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Event {
    NodeSeen { at: String, node: Node },
    ReportRecorded { at: String, report: ExecutionReport },
    JobQueued { at: String, job: Job },
    SittingQueued { at: String, sitting: Sitting },
    StateSet { at: String, target: String, state: State, by: String, reason: String },
    RunRecorded { at: String, run: Run },
    /// A run or resume used a sign. `approval` is how the run records it (`class:<name>/<signer>` under a class, else
    /// the intent id); `intent` names the sign itself. Facts written before `intent` existed have none: their line, and
    /// so its hash, is unchanged, since a None is never written.
    ApprovalConsumed {
        at: String,
        approval: String,
        job: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intent: Option<String>,
    },
    /// The chooser's pick for a job signed `runs_on: anywhere`, recorded when sync-node sends it there. The first one
    /// for a job is its claim: the job goes to that node only, and every other node refuses it. Not signed (`place`).
    JobPlaced { at: String, job: String, node: String, why: String },
    /// A run is starting (who, what, where, which process and log). Its end is the RunRecorded with its id.
    RunStarted { at: String, start: RunStart },
    /// A fleet-decisions script became this job; it is retired after the job's first real run.
    ScriptImported { at: String, import: ScriptImport },
    /// An imported script was moved into retired/ after its job's first real run: part of that run's record.
    ScriptRetired { at: String, retirement: ScriptRetirement },
}

pub struct Journal {
    dir: PathBuf,
}

fn private_dir(p: &Path) -> Result<()> {
    if !p.exists() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(p).with_context(|| format!("create {}", p.display()))?;
    }
    Ok(())
}

impl Journal {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Journal> {
        let dir = dir.into();
        private_dir(&dir)?;
        private_dir(&dir.join("blobs"))?;
        private_dir(&dir.join("consumed"))?;
        Ok(Journal { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn events_path(&self) -> PathBuf {
        self.dir.join("events.jsonl")
    }

    /// One line, one write() on an O_APPEND file: concurrent appenders interleave whole lines.
    pub fn append(&self, e: &Event) -> Result<()> {
        let mut line = serde_json::to_string(e)?;
        line.push('\n');
        let mut f = OpenOptions::new().create(true).append(true).mode(0o600).open(self.events_path())?;
        f.write_all(line.as_bytes())?;
        f.sync_data().ok();
        self.tell_subscribers();
        Ok(())
    }

    /// Where the record's subscribers listen: one Unix socket each (`praxis serve-runs`), in `<state>/changes/`.
    fn changes_dir(&self) -> PathBuf {
        self.dir.join("changes")
    }

    /// Every write to the record tells each subscriber, so a subscriber waits on its socket and never looks again on
    /// a timer. The connection is the whole message. A socket nobody listens on any more is removed.
    fn tell_subscribers(&self) {
        let Ok(dir) = fs::read_dir(self.changes_dir()) else { return };
        for e in dir.flatten() {
            let p = e.path();
            if p.extension().map_or(true, |x| x != "sock") {
                continue;
            }
            match UnixStream::connect(&p) {
                Ok(_) => {}
                Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound) => {
                    let _ = fs::remove_file(&p);
                }
                Err(_) => {}
            }
        }
    }

    /// Subscribes to the record: every later `append`, from any process, wakes `wait_change` on the returned socket.
    pub fn subscribe(&self) -> Result<UnixListener> {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = self.changes_dir();
        private_dir(&dir)?;
        let p = dir.join(format!("{}-{}.sock", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_file(&p);
        UnixListener::bind(&p).with_context(|| format!("listen on {}", p.display()))
    }

    /// Every event in the record. No events file yet is the one way to read an empty record: any other error opening
    /// or reading it is an error, never an empty record that would hide what was recorded.
    pub fn load(&self) -> Result<Vec<Event>> {
        let p = self.events_path();
        let f = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => bail!("the record {} could not be read: {e}", p.display()),
        };
        let mut out = vec![];
        for (n, line) in BufReader::new(f).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            out.push(serde_json::from_str(&line).map_err(|e| anyhow!("{}:{}: {}", Shown::new(&p.display().to_string()), n + 1, Shown::new(&e.to_string())))?);
        }
        Ok(out)
    }

    fn blob_path(&self, sha: &str) -> Result<PathBuf> {
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            bail!("not a sha256: {}", Shown::new(&format!("{sha:?}")));
        }
        Ok(self.dir.join("blobs").join(sha))
    }

    pub fn put_blob(&self, bytes: &[u8]) -> Result<String> {
        let sha = sha256_hex(bytes);
        let p = self.blob_path(&sha)?;
        if !p.exists() {
            let tmp = p.with_extension(format!("tmp{}", std::process::id()));
            let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(bytes)?;
            fs::rename(&tmp, &p)?;
        }
        Ok(sha)
    }

    /// Reads a blob and re-hashes it: a blob whose bytes changed since review is an error, not a script.
    pub fn get_blob(&self, sha: &str) -> Result<Vec<u8>> {
        let bytes = fs::read(self.blob_path(sha)?).with_context(|| format!("blob {sha} is missing"))?;
        let got = sha256_hex(&bytes);
        if got != sha {
            bail!("blob {sha} has changed on disk (now {got}); refusing to use it");
        }
        Ok(bytes)
    }

    /// Single-use ledger: true the first time, false ever after (O_EXCL).
    pub fn consume(&self, approval: &str) -> Result<bool> {
        match OpenOptions::new().create_new(true).write(true).mode(0o600).open(self.consumed_path(approval)?) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn consumed_path(&self, approval: &str) -> Result<PathBuf> {
        if approval.is_empty() || !approval.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            bail!("bad approval id {}", Shown::new(&format!("{approval:?}")));
        }
        Ok(self.dir.join("consumed").join(approval))
    }

    /// Was `approval` used up? Ok(true) when its entry is there, Ok(false) only when the OS says it is not (NotFound).
    /// Any other answer (unreadable dir, a path part that is not a dir, an id that is not one) is an Err, never
    /// "unused": a caller refuses on it (`path.exists()` said false on every error, which read as unused).
    pub fn is_consumed(&self, approval: &str) -> Result<bool> {
        let p = self.consumed_path(approval)?;
        match fs::symlink_metadata(&p) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(anyhow!("cannot tell whether approval {approval} was used: {}", Shown::new(&e.to_string()))),
        }
    }

    /// Tests read the ledger often; an error there fails the test, never reads as unused.
    #[cfg(test)]
    pub fn used(&self, approval: &str) -> bool {
        self.is_consumed(approval).expect("the consumed ledger is readable")
    }
}

/// Blocks until a write to the record wakes this subscriber, then takes every other wake already waiting, so a burst
/// of writes is one wake. False if the socket failed.
pub fn wait_change(sub: &UnixListener) -> bool {
    if sub.accept().is_err() {
        return false;
    }
    if sub.set_nonblocking(true).is_ok() {
        while sub.accept().is_ok() {}
        let _ = sub.set_nonblocking(false);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn events_round_trip_in_order_and_files_are_private() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path().join("praxis")).unwrap();
        for i in 0..3 {
            j.append(&Event::StateSet { at: format!("t{i}"), target: "x".into(), state: State::Waiting, by: "a".into(), reason: "(weird) 'quotes' \"and\" \n newline".into() }).unwrap();
        }
        let ev = j.load().unwrap();
        assert_eq!(ev.len(), 3);
        assert!(matches!(&ev[2], Event::StateSet { at, .. } if at == "t2"));
        let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(j.dir().to_path_buf()), 0o700);
        assert_eq!(mode(j.dir().join("events.jsonl")), 0o600);
    }

    #[test]
    fn a_corrupt_line_names_its_line() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path()).unwrap();
        fs::write(t.path().join("events.jsonl"), "{\"type\":\"nope\"}\n").unwrap();
        assert!(j.load().unwrap_err().to_string().contains(":1:"));
    }

    #[test]
    fn blobs_are_content_addressed_and_tamper_evident() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path()).unwrap();
        let sha = j.put_blob(b"echo hi\n").unwrap();
        assert_eq!(j.put_blob(b"echo hi\n").unwrap(), sha);
        assert_eq!(j.get_blob(&sha).unwrap(), b"echo hi\n");
        fs::write(t.path().join("blobs").join(&sha), b"rm -rf ~\n").unwrap();
        assert!(j.get_blob(&sha).unwrap_err().to_string().contains("changed on disk"));
        assert!(j.get_blob("../../etc/passwd").is_err());
    }

    #[test]
    fn every_append_wakes_each_subscriber_and_a_gone_one_is_removed() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path()).unwrap();
        let (a, b) = (j.subscribe().unwrap(), j.subscribe().unwrap());
        for s in [&a, &b] {
            s.set_nonblocking(true).unwrap();
            assert!(s.accept().is_err(), "no wake before a write");
        }
        let gone = j.subscribe().unwrap();
        let gone_path = gone.local_addr().unwrap().as_pathname().unwrap().to_path_buf();
        drop(gone);
        j.append(&Event::StateSet { at: "t".into(), target: "x".into(), state: State::Waiting, by: "a".into(), reason: "r".into() }).unwrap();
        for s in [&a, &b] {
            assert!(s.accept().is_ok(), "the write woke every subscriber");
            assert!(s.accept().is_err(), "once");
            s.set_nonblocking(false).unwrap();
        }
        assert!(!gone_path.exists(), "a subscriber that is gone is removed");
        j.append(&Event::StateSet { at: "t2".into(), target: "x".into(), state: State::Waiting, by: "a".into(), reason: "r".into() }).unwrap();
        j.append(&Event::StateSet { at: "t3".into(), target: "x".into(), state: State::Waiting, by: "a".into(), reason: "r".into() }).unwrap();
        assert!(wait_change(&a), "a burst of writes is one wake");
        a.set_nonblocking(true).unwrap();
        assert!(a.accept().is_err(), "and nothing is left over");
    }

    /// Codex on praxis#59 66c9557 (journal.rs:120–126): `exists()` said false on any error, so a record that could not
    /// be read loaded as an empty one. Only a missing events file is an empty record now.
    #[test]
    fn an_unreadable_record_is_an_error_not_an_empty_record() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path()).unwrap();
        assert!(j.load().unwrap().is_empty(), "no events file yet: an empty record");
        // A symlink to itself cannot be opened by anyone, root included (ELOOP).
        std::os::unix::fs::symlink("events.jsonl", t.path().join("events.jsonl")).unwrap();
        let e = j.load().unwrap_err().to_string();
        assert!(e.contains("the record") && e.contains("could not be read"), "{e}");
    }

    /// The single-use ledger: only "no such entry" is unused; any other error is an Err that callers refuse on.
    #[test]
    fn an_unreadable_consumed_entry_is_an_error_not_unused() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path()).unwrap();
        assert!(j.consume("abc123").unwrap());
        fs::remove_dir_all(t.path().join("consumed")).unwrap();
        fs::write(t.path().join("consumed"), b"not a dir").unwrap();
        let e = j.is_consumed("abc123").unwrap_err().to_string();
        assert!(e.contains("cannot tell whether approval abc123 was used"), "{e}");
        assert!(j.is_consumed("other").is_err());
    }

    #[test]
    fn consume_is_single_use() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path()).unwrap();
        assert!(j.consume("abc123").unwrap());
        assert!(!j.consume("abc123").unwrap());
        assert!(j.used("abc123"));
        assert!(!j.is_consumed("never").unwrap());
        assert!(j.consume("../x").is_err());
        assert!(j.is_consumed("../x").is_err(), "an id that is not one is an error, never unused");
    }

    /// The ledger read fails closed (Codex on ec70c17, journal.rs:177): `exists()` said false on every I/O error, so an
    /// unreadable entry read as unused. A `consumed` that is a file makes every lookup under it fail with ENOTDIR (as
    /// root too), and that is an Err, not Ok(false).
    #[test]
    fn an_unreadable_consumed_entry_is_an_error_not_unused() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path()).unwrap();
        assert!(j.consume("abc123").unwrap());
        fs::remove_dir_all(t.path().join("consumed")).unwrap();
        fs::write(t.path().join("consumed"), b"not a dir").unwrap();
        let e = j.is_consumed("abc123").unwrap_err().to_string();
        assert!(e.contains("cannot tell whether approval abc123 was used"), "{e}");
        assert!(j.is_consumed("other").is_err());
    }

    /// A use fact written before facts named their sign still parses, with no sign, and writes back byte for byte, so
    /// its hash (`nodesync::event_hash`, what sync compares) is unchanged; a new fact carries its sign.
    #[test]
    fn an_old_use_fact_without_its_sign_parses_and_hashes_as_it_did() {
        let old = r#"{"type":"approval-consumed","at":"2026-11-07T10:00:00Z","approval":"class:land/work-desktop","job":"0123456789ab"}"#;
        let e: Event = serde_json::from_str(old).unwrap();
        assert_eq!(e, Event::ApprovalConsumed { at: "2026-11-07T10:00:00Z".into(), approval: "class:land/work-desktop".into(), job: "0123456789ab".into(), intent: None });
        assert_eq!(serde_json::to_string(&e).unwrap(), old);
        assert_eq!(crate::nodesync::event_hash(&e), sha256_hex(old.as_bytes()));
        // Through the record too: appended and loaded back, it is the same fact.
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path().join("j")).unwrap();
        std::fs::write(t.path().join("j/events.jsonl"), format!("{old}\n")).unwrap();
        assert_eq!(j.load().unwrap(), vec![e]);
        let new = Event::ApprovalConsumed { at: "2026-12-19T10:00:00Z".into(), approval: "class:land/work-desktop".into(), job: "0123456789ab".into(), intent: Some("aabbccddeeff".into()) };
        let line = serde_json::to_string(&new).unwrap();
        assert!(line.ends_with(r#","intent":"aabbccddeeff"}"#), "{line}");
        assert_eq!(serde_json::from_str::<Event>(&line).unwrap(), new);
    }
}
