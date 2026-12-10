//! Policy consent: a closed list of read-only jobs that run without Bobby's signature.
//!
//! Every other job still needs a signed chitin intent (`approval`). A job runs on the policy only when it
//! matches one declared entry exactly: the same script bytes (by sha256), the same boundary, target,
//! PATH, variables and network setting. And it must need nothing a signature exists to guard: no secret,
//! no read-write mount, no inputs, no hands step, no undo script, and a timeout no longer than the entry allows.
//!
//! The list is a JSON file named by `PRAXIS_POLICY`. home renders it into the nix store and the `praxis`
//! wrapper sets the variable, so the list is changed by a reviewed home change, never by a session. With
//! no file, nothing runs on the policy and praxis behaves exactly as before.
//!
//! A policy run is recorded like a signed one: the run's `approval` is `policy:<entry name>`, so "who let
//! this run" always has an answer. A policy approval is not single use: the same declared job may run again.
//!
//! The file:
//! ```json
//! { "read_only": [ { "name": "planar-box-inventory", "script_sha256": "<64 hex>", "boundary": "remote",
//!     "target": "child-base@planar-jump", "max_timeout_secs": 300 } ] }
//! ```
//! `path` and `vars` default to empty, `network` to false, `target` to none. They must equal the job's.
use crate::model::{Boundary, Job};
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// The prefix of a policy approval's id, as recorded on the run.
pub const PREFIX: &str = "policy:";

#[derive(Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub script_sha256: String,
    pub boundary: Boundary,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub path: Vec<String>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    #[serde(default)]
    pub network: bool,
    pub max_timeout_secs: u64,
}

#[derive(Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub read_only: Vec<Entry>,
}

fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Policy {
    /// Parses and checks a policy. A malformed file is an error, never an empty list: a typo must not
    /// silently turn the policy off (or on).
    pub fn parse(bytes: &[u8]) -> Result<Policy> {
        let p: Policy = serde_json::from_slice(bytes).context("the policy file is not valid policy JSON")?;
        let mut seen = std::collections::BTreeSet::new();
        for e in &p.read_only {
            if !name_ok(&e.name) {
                bail!("policy entry name {:?} is not lowercase letters, digits and dashes", e.name);
            }
            if !seen.insert(e.name.clone()) {
                bail!("policy entry {} is declared twice", e.name);
            }
            if !hex64(&e.script_sha256) {
                bail!("policy entry {}: script_sha256 is 64 lowercase hex", e.name);
            }
            if e.max_timeout_secs == 0 || e.max_timeout_secs > 3600 {
                bail!("policy entry {}: max_timeout_secs is 1..3600", e.name);
            }
        }
        Ok(p)
    }

    /// Reads the policy file, if one is named. None when no file is named.
    pub fn load(path: Option<&Path>) -> Result<Option<Policy>> {
        let Some(path) = path else { return Ok(None) };
        let bytes = std::fs::read(path).with_context(|| format!("reading the policy file {}", path.display()))?;
        Policy::parse(&bytes).map(Some)
    }

    /// The entry this job runs under, or why it runs under none. The reasons are for the refusal message.
    pub fn admit(&self, job: &Job) -> Result<&Entry> {
        let script = job.script_sha256.as_deref().ok_or_else(|| anyhow!("a hands step always needs a signature"))?;
        let entry = self.read_only.iter().find(|e| e.script_sha256 == script).ok_or_else(|| anyhow!("its script is not on the read-only list"))?;
        let m = &job.manifest;
        let differs = |what: &str| anyhow!("it differs from policy entry {} in its {what}", entry.name);
        if job.hands.is_some() {
            bail!("a hands step always needs a signature");
        }
        if m.boundary != entry.boundary {
            return Err(differs("boundary"));
        }
        if m.target != entry.target {
            return Err(differs("target"));
        }
        if m.path != entry.path {
            return Err(differs("PATH"));
        }
        if m.vars != entry.vars {
            return Err(differs("variables"));
        }
        if m.network != entry.network {
            return Err(differs("network setting"));
        }
        if m.timeout_secs > entry.max_timeout_secs {
            return Err(differs("timeout (longer than the entry allows)"));
        }
        if !m.secrets.is_empty() {
            bail!("it names a secret");
        }
        if m.mounts.iter().any(|x| x.rw) {
            bail!("it mounts a path read-write");
        }
        if !m.inputs.is_empty() {
            bail!("it takes inputs");
        }
        if m.undo_script_sha256.is_some() {
            bail!("it has an undo script, so it changes something");
        }
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Manifest, Mount};

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn manifest() -> Manifest {
        Manifest {
            boundary: Boundary::Remote,
            reason: None,
            flake: None,
            path: vec![],
            vars: BTreeMap::new(),
            network: false,
            mounts: vec![],
            secrets: vec![],
            inputs: vec![],
            effect: "reads".into(),
            undo: Some("nothing".into()),
            undo_script_sha256: None,
            timeout_secs: 300,
            target: Some("child-base@planar-jump".into()),
            requires: None,
            data: None,
            runs_on: None,
        }
    }

    fn job(m: Manifest) -> Job {
        Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "seat-a".into(), kind: "untrusted".into(), created_at: "2026-12-10T00:00:00Z".into(), script_sha256: Some(SHA.into()), hands: None, manifest: m, sitting: None, supersedes: None }
    }

    fn policy() -> Policy {
        Policy::parse(format!(r#"{{"read_only":[{{"name":"box-inventory","script_sha256":"{SHA}","boundary":"remote","target":"child-base@planar-jump","max_timeout_secs":300}}]}}"#).as_bytes()).unwrap()
    }

    #[test]
    fn a_job_matching_an_entry_exactly_is_admitted() {
        assert_eq!(policy().admit(&job(manifest())).unwrap().name, "box-inventory");
    }

    #[test]
    fn anything_a_signature_guards_takes_the_job_off_the_policy() {
        let p = policy();
        let refused = |f: &dyn Fn(&mut Job)| {
            let mut j = job(manifest());
            f(&mut j);
            p.admit(&j).unwrap_err().to_string()
        };
        assert!(refused(&|j| j.script_sha256 = Some("b".repeat(64))).contains("not on the read-only list"));
        assert!(refused(&|j| j.script_sha256 = None).contains("hands"));
        assert!(refused(&|j| j.manifest.boundary = Boundary::None).contains("boundary"));
        assert!(refused(&|j| j.manifest.target = Some("other-box@planar-jump".into())).contains("target"));
        assert!(refused(&|j| j.manifest.path = vec!["/tmp/evil".into()]).contains("PATH"));
        assert!(refused(&|j| {
            j.manifest.vars.insert("LD_PRELOAD".into(), "/x".into());
        })
        .contains("variables"));
        assert!(refused(&|j| j.manifest.network = true).contains("network"));
        assert!(refused(&|j| j.manifest.timeout_secs = 301).contains("timeout"));
        assert!(refused(&|j| j.manifest.secrets = vec!["op-item".into()]).contains("secret"));
        assert!(refused(&|j| j.manifest.mounts = vec![Mount { path: "/x".into(), rw: true }]).contains("read-write"));
        assert!(refused(&|j| j.manifest.undo_script_sha256 = Some(SHA.into())).contains("undo script"));
    }

    #[test]
    fn a_read_only_mount_is_allowed() {
        let mut m = manifest();
        m.mounts = vec![Mount { path: "/x".into(), rw: false }];
        assert!(policy().admit(&job(m)).is_ok());
    }

    #[test]
    fn a_malformed_policy_is_an_error_not_an_empty_list() {
        assert!(Policy::parse(b"{").is_err());
        assert!(Policy::parse(br#"{"read_only":[{"name":"x","script_sha256":"nothex","boundary":"remote","max_timeout_secs":1}]}"#).is_err());
        assert!(Policy::parse(br#"{"readonly":[]}"#).is_err(), "an unknown key is refused, so a typo cannot empty the list");
        assert!(Policy::parse(format!(r#"{{"read_only":[{{"name":"Bad Name","script_sha256":"{SHA}","boundary":"remote","max_timeout_secs":1}}]}}"#).as_bytes()).is_err());
        assert!(Policy::parse(format!(r#"{{"read_only":[{{"name":"x","script_sha256":"{SHA}","boundary":"remote","max_timeout_secs":0}}]}}"#).as_bytes()).is_err());
        let dup = format!(r#"{{"read_only":[{{"name":"x","script_sha256":"{SHA}","boundary":"remote","max_timeout_secs":1}},{{"name":"x","script_sha256":"{SHA}","boundary":"remote","max_timeout_secs":1}}]}}"#);
        assert!(Policy::parse(dup.as_bytes()).is_err());
        assert_eq!(Policy::parse(b"{}").unwrap(), Policy::default());
    }

    #[test]
    fn no_file_named_means_no_policy() {
        assert_eq!(Policy::load(None).unwrap(), None);
    }
}
