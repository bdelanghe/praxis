//! The local write-ahead record: one append-only events file, content-addressed blobs, a consumed-approvals
//! ledger. Everything in it is a fact; current state is folded from it (`fold`). Facto is the projection
//! (`facto`), so a job queued while facto is down is not lost.
use crate::digest::sha256_hex;
use crate::model::{Job, Run, RunStart, Sitting, State};
use crate::report::{ExecutionReport, Node};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Event {
    NodeSeen { at: String, node: Node },
    ReportRecorded { at: String, report: ExecutionReport },
    JobQueued { at: String, job: Job },
    SittingQueued { at: String, sitting: Sitting },
    StateSet { at: String, target: String, state: State, by: String, reason: String },
    RunRecorded { at: String, run: Run },
    ApprovalConsumed { at: String, approval: String, job: String },
    /// A run is starting (who, what, where, which process and log). Its end is the RunRecorded with its id.
    RunStarted { at: String, start: RunStart },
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
        Ok(())
    }

    pub fn load(&self) -> Result<Vec<Event>> {
        let p = self.events_path();
        if !p.exists() {
            return Ok(vec![]);
        }
        let mut out = vec![];
        for (n, line) in BufReader::new(File::open(&p)?).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            out.push(serde_json::from_str(&line).map_err(|e| anyhow!("{}:{}: {e}", p.display(), n + 1))?);
        }
        Ok(out)
    }

    fn blob_path(&self, sha: &str) -> Result<PathBuf> {
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            bail!("not a sha256: {sha:?}");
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
        if approval.is_empty() || !approval.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            bail!("bad approval id {approval:?}");
        }
        match OpenOptions::new().create_new(true).write(true).mode(0o600).open(self.dir.join("consumed").join(approval)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub fn is_consumed(&self, approval: &str) -> bool {
        self.dir.join("consumed").join(approval).exists()
    }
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
    fn consume_is_single_use() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::open(t.path()).unwrap();
        assert!(j.consume("abc123").unwrap());
        assert!(!j.consume("abc123").unwrap());
        assert!(j.is_consumed("abc123"));
        assert!(j.consume("../x").is_err());
    }
}
