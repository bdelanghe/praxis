//! Policy: classes that say which seat may sign a routine job in Bobby's place. A job never runs unsigned by
//! someone — a `classes` entry only widens WHO may sign (`approval::verify_as`): a seat's own chitin key,
//! never a machine key, and never for anything the hard deny list below rules out. Machine-key self-approval
//! (a job running on a hash match, with no signature at all) does not exist here and never will: every job
//! needs an approval, and the job's class says whose.
//!
//! The file is named by `PRAXIS_POLICY`. home renders it into the nix store and the `praxis` wrapper sets the
//! variable, so it changes only through a reviewed home change. With no file, nothing changes: every job still
//! needs Bobby's own signature, exactly as today.
//!
//! ```json
//! {
//!   "classes": [ { "name": "land", "job_names": ["land/*"], "source_dir": "/Users/example/.local/state/fleet-decisions",
//!       "approver": {"seats": ["work-desktop", "consultant"]}, "allow": ["uncontained", "agent"],
//!       "max_timeout_secs": 1800, "expires": "2026-12-27T00:00:00Z" } ]
//! }
//! ```
use crate::model::Job;
use crate::widening::{widenings, Widening};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Deserializer};
use std::path::Path;

/// A job name starting with any of these is never covered by a class, whatever the file says: money,
/// deletions and keys/widenings reach Bobby alone. Kept in code, never in the file.
pub const DENY_NAME_PREFIXES: &[&str] = &["pay/", "buy/", "refund/", "transfer/", "delete/", "purge/", "drop/", "rm/", "widen/", "grant/", "key/", "passkey/"];

/// How far out a class's `expires` may be set, from when the file is loaded.
const MAX_EXPIRES_OUT_SECS: u64 = 30 * 86_400;

fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Who may sign a job the class covers. `Bobby`: today's rule, unchanged (signer `bobby`, verifier webauthn or
/// external-signer). `Seats`: one of the named chitin seats, signing with its own seat key
/// (`approval::SEAT_VERIFIER`), counts too. A job matching no class is a bobby job by default: nobody but him
/// may ever sign for it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Approver {
    Bobby,
    Seats(Vec<String>),
}

impl<'de> Deserialize<'de> for Approver {
    fn deserialize<D>(d: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Named(String),
            Seats {
                seats: Vec<String>,
            },
        }
        match Raw::deserialize(d)? {
            Raw::Named(s) if s == "bobby" => Ok(Approver::Bobby),
            Raw::Named(s) => Err(serde::de::Error::custom(format!("approver {s:?} is not \"bobby\"; a seat approver is {{\"seats\": [...]}}"))),
            Raw::Seats { seats } => Ok(Approver::Seats(seats)),
        }
    }
}

/// A widening a class may carry. Only these two: a class never grants secrets, sudo, network, an undeclared or
/// unenforced boundary, a looser-than-kind sandbox, a hooks mount, or a seat job — those reach Bobby alone, and
/// the type here makes them impossible to name in the file (an unknown value refuses the whole policy at parse).
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum AllowedWidening {
    Uncontained,
    Agent,
}

#[derive(Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Class {
    pub name: String,
    /// Globs (`*`) over the job's declared name, e.g. `["land/*"]`.
    pub job_names: Vec<String>,
    /// The absolute directory the script must sit under (symlinks resolved); never a `retired/` tree.
    pub source_dir: String,
    pub approver: Approver,
    #[serde(default)]
    pub allow: Vec<AllowedWidening>,
    pub max_timeout_secs: u64,
    /// ISO-8601, at most 30 days past when the file was loaded. An expired class covers nothing, and the
    /// refusal names it.
    pub expires: String,
}

#[derive(Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub classes: Vec<Class>,
}

impl Policy {
    /// Parses and checks a policy as of `now` (epoch seconds): a malformed file is an error, never an empty
    /// list, so a typo must not silently turn the policy off (or on). `now` only bounds how far `expires` may
    /// be set; whether a class is expired right now is checked at `class_for`, not here, so an old file does
    /// not start refusing every praxis command the day after it lapses.
    pub fn parse(bytes: &[u8], now: u64) -> Result<Policy> {
        let p: Policy = serde_json::from_slice(bytes).context("the policy file is not valid policy JSON")?;
        let mut cseen = std::collections::BTreeSet::new();
        for c in &p.classes {
            if !name_ok(&c.name) {
                bail!("class name {:?} is not lowercase letters, digits and dashes", c.name);
            }
            if !cseen.insert(c.name.clone()) {
                bail!("class {} is declared twice", c.name);
            }
            if c.job_names.is_empty() || c.job_names.iter().any(|g| g.is_empty()) {
                bail!("class {}: job_names must be one or more non-empty globs", c.name);
            }
            if !c.source_dir.starts_with('/') || c.source_dir.split('/').any(|p| p == "retired") {
                bail!("class {}: source_dir must be an absolute path, and not a retired/ tree", c.name);
            }
            if let Approver::Seats(seats) = &c.approver {
                if seats.is_empty() || seats.iter().any(|s| !name_ok(s)) {
                    bail!("class {}: approver seats must be one or more lowercase names", c.name);
                }
                // A seat may approve its own jobs with its own key; a seats class must never be able to reach
                // the hard deny list at all, so this is refused at load, not left to be caught per-job later.
                for g in &c.job_names {
                    if let Some(p) = DENY_NAME_PREFIXES.iter().find(|p| glob_can_reach_prefix(g, p)) {
                        bail!("class {}: job_names {:?} can reach the deny-listed {:?}, which a seats class may never approve", c.name, g, p);
                    }
                }
            }
            if c.max_timeout_secs == 0 || c.max_timeout_secs > 86_400 {
                bail!("class {}: max_timeout_secs is 1..86400", c.name);
            }
            let expires = crate::clock::parse_iso(&c.expires).ok_or_else(|| anyhow!("class {}: expires is not an ISO-8601 time", c.name))?;
            if expires > now + MAX_EXPIRES_OUT_SECS {
                bail!("class {}: expires is more than 30 days out ({})", c.name, c.expires);
            }
        }
        Ok(p)
    }

    /// Reads the policy file, if one is named. None when no file is named.
    pub fn load(path: Option<&Path>) -> Result<Option<Policy>> {
        let Some(path) = path else { return Ok(None) };
        let bytes = std::fs::read(path).with_context(|| format!("reading the policy file {}", path.display()))?;
        Policy::parse(&bytes, crate::clock::now_secs()).map(Some)
    }

    /// The class covering `job`, if one does. `script_path`: where its script lives on disk now (a fleet-decisions
    /// import's recorded path), checked against the class's `source_dir`; a job with no such path (queued without
    /// an import record) never matches a class. `now`: epoch seconds, for the expiry check.
    pub fn class_for(&self, job: &Job, script_path: Option<&str>, now: u64) -> Option<&Class> {
        self.classes.iter().find(|c| class_admits(c, job, script_path, now).is_ok())
    }

    /// Why the first class whose `job_names` matches `job`'s name does not cover it. For `praxis show`, as the
    /// explanation when `class_for` found none: callers must try `class_for` first, since a later class in the
    /// list may admit the job even when an earlier, merely name-matching one refuses it. None when no class's
    /// `job_names` even matches the job's name.
    pub fn explain(&self, job: &Job, script_path: Option<&str>, now: u64) -> Option<std::result::Result<&Class, String>> {
        self.classes.iter().find(|c| c.job_names.iter().any(|g| glob_match(g, &job.name))).map(|c| class_admits(c, job, script_path, now).map(|()| c))
    }
}

/// Could some name the glob `pattern` matches start with `prefix`? Used only to refuse, at load, a seats class
/// whose `job_names` could ever reach a deny-listed prefix — so `"pay/a*"` is caught, not just a glob that
/// matches one sample name literally. Over-approximates at a `*` (treats it as reaching the prefix at once):
/// a safe direction for a security gate, since it can only refuse more, never admit a class it should refuse.
fn glob_can_reach_prefix(pattern: &str, prefix: &str) -> bool {
    let (mut p, mut s) = (pattern.as_bytes(), prefix.as_bytes());
    loop {
        match (p.first(), s.first()) {
            (_, None) => return true,
            (Some(b'*'), _) => return true,
            (None, Some(_)) => return false,
            (Some(a), Some(b)) if a == b => (p, s) = (&p[1..], &s[1..]),
            _ => return false,
        }
    }
}

/// A plain `*`-glob match (no other metacharacters): `*` stands for any run of characters, including none.
fn glob_match(pattern: &str, s: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(b'*') => (0..=s.len()).any(|i| go(&p[1..], &s[i..])),
            Some(c) => s.first() == Some(c) && go(&p[1..], &s[1..]),
        }
    }
    go(pattern.as_bytes(), s.as_bytes())
}

/// Is `path` (a script's recorded location) under `source_dir`, symlinks resolved, and not a `retired/` tree?
/// False (never grants) when either side cannot be resolved: a moved or missing script never matches.
fn under_source_dir(source_dir: &str, path: &str) -> bool {
    let Ok(dir) = std::fs::canonicalize(source_dir) else { return false };
    let Ok(script) = std::fs::canonicalize(path) else { return false };
    if script.components().any(|c| c.as_os_str() == "retired") {
        return false;
    }
    script.starts_with(&dir)
}

/// Every reason a class does not cover `job`, checked in full regardless of `approver`: the hard deny list
/// (name prefix, secrets, sudo, hooks, seat kind) applies the same whether the class's approver is Bobby or a
/// seat, so a bobby-class never quietly becomes a wider grant than a seats one.
fn class_admits(c: &Class, job: &Job, script_path: Option<&str>, now: u64) -> std::result::Result<(), String> {
    if !c.job_names.iter().any(|g| glob_match(g, &job.name)) {
        return Err(format!("job name {:?} does not match class {}'s job_names", job.name, c.name));
    }
    if DENY_NAME_PREFIXES.iter().any(|p| job.name.starts_with(p)) {
        return Err(format!("job name {:?} starts with a money, deletion or key prefix; no class ever covers it", job.name));
    }
    let Some(path) = script_path else {
        return Err(format!("job {} has no recorded script path to check against class {}'s source_dir", job.id, c.name));
    };
    if !under_source_dir(&c.source_dir, path) {
        return Err(format!("its script is not under class {}'s source_dir ({})", c.name, c.source_dir));
    }
    let expires = crate::clock::parse_iso(&c.expires).ok_or_else(|| format!("class {} has an unparseable expires", c.name))?;
    if now > expires {
        return Err(format!("class {} expired at {}", c.name, c.expires));
    }
    if job.manifest.timeout_secs > c.max_timeout_secs {
        return Err(format!("its timeout is longer than class {}'s max_timeout_secs", c.name));
    }
    if job.kind == crate::model::SEAT_KIND {
        return Err(format!("it is a seat job; class {} never covers one", c.name));
    }
    if !job.manifest.secrets.is_empty() {
        return Err(format!("it names a secret; class {} never covers one", c.name));
    }
    if job.manifest.requires.as_ref().is_some_and(|r| r.capabilities.iter().any(|cap| cap == "sudo" || cap == "root")) {
        return Err(format!("it needs sudo or root; class {} never covers one", c.name));
    }
    for w in widenings(job) {
        let allowed = match w {
            Widening::Uncontained => c.allow.contains(&AllowedWidening::Uncontained),
            Widening::Agent => c.allow.contains(&AllowedWidening::Agent),
            _ => false,
        };
        if !allowed {
            return Err(format!("it {w}, which class {} does not allow", c.name));
        }
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::model::{Boundary, Manifest};
    use std::collections::BTreeMap;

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
            dry_mode: false,
            args: vec![],
            agent: false,
            start_on_sign: None,
        }
    }

    fn job(m: Manifest) -> Job {
        Job { id: "0123456789ab".into(), name: String::new(), title: "t".into(), why: "w".into(), asker: "seat-a".into(), kind: "untrusted".into(), created_at: "2026-12-10T00:00:00Z".into(), script_sha256: Some(SHA.into()), hands: None, manifest: m, sitting: None, supersedes: None }
    }

    #[test]
    fn a_malformed_policy_is_an_error_not_an_empty_list() {
        assert!(Policy::parse(b"{", 0).is_err());
        assert!(Policy::parse(br#"{"classes":[{"name":"land","job_names":["land/*"]}]}"#, 0).is_err(), "a class missing required fields is refused");
        assert!(Policy::parse(br#"{"readonly":[]}"#, 0).is_err(), "an unknown key is refused, so a typo cannot empty the list");
        let now = crate::clock::parse_iso("2026-12-13T00:00:00Z").unwrap();
        let dup = r#"{"classes":[{"name":"x","job_names":["a/*"],"source_dir":"/x","approver":"bobby","allow":[],"max_timeout_secs":1,"expires":"2026-12-27T00:00:00Z"},{"name":"x","job_names":["b/*"],"source_dir":"/x","approver":"bobby","allow":[],"max_timeout_secs":1,"expires":"2026-12-27T00:00:00Z"}]}"#;
        assert!(Policy::parse(dup.as_bytes(), now).unwrap_err().to_string().contains("declared twice"), "a class name declared twice is refused");
        assert_eq!(Policy::parse(b"{}", 0).unwrap(), Policy::default());
    }

    #[test]
    fn no_file_named_means_no_policy() {
        assert_eq!(Policy::load(None).unwrap(), None);
    }

    /// A minimal class JSON fragment with `extra` merged in (so tests can override one field at a time).
    fn class_json(extra: &str) -> String {
        format!(r#"{{"classes":[{{"name":"land","job_names":["land/*"],"source_dir":"SRC","approver":{{"seats":["work-desktop"]}},"allow":["uncontained","agent"],"max_timeout_secs":1800,"expires":"2026-12-27T00:00:00Z"{extra}}}]}}"#)
    }

    #[test]
    fn a_class_refuses_an_allow_value_that_is_not_uncontained_or_agent() {
        let bad = r#"{"classes":[{"name":"land","job_names":["land/*"],"source_dir":"/x","approver":{"seats":["work-desktop"]},"allow":["secrets"],"max_timeout_secs":1800,"expires":"2026-12-27T00:00:00Z"}]}"#;
        let e = Policy::parse(bad.as_bytes(), crate::clock::parse_iso("2026-12-13T00:00:00Z").unwrap()).unwrap_err().to_string();
        assert!(e.contains("not valid policy JSON"), "{e}");
    }

    #[test]
    fn a_class_refuses_an_approver_that_is_not_bobby_or_seats() {
        let bad = r#"{"classes":[{"name":"land","job_names":["land/*"],"source_dir":"/x","approver":"alice","allow":[],"max_timeout_secs":1800,"expires":"2026-12-27T00:00:00Z"}]}"#;
        assert!(Policy::parse(bad.as_bytes(), 0).is_err());
    }

    #[test]
    fn a_seats_class_whose_job_names_could_reach_the_deny_list_fails_to_load() {
        let now = crate::clock::parse_iso("2026-12-13T00:00:00Z").unwrap();
        for glob in ["pay/*", "p*", "*", "pay/a*"] {
            let bad = format!(r#"{{"classes":[{{"name":"land","job_names":[{glob:?}],"source_dir":"/x","approver":{{"seats":["work-desktop"]}},"allow":["uncontained","agent"],"max_timeout_secs":1800,"expires":"2026-12-27T00:00:00Z"}}]}}"#);
            let e = Policy::parse(bad.as_bytes(), now).unwrap_err().to_string();
            assert!(e.contains("deny-listed"), "glob {glob:?}: {e}");
        }
        // A bobby-class is not stopped by this check (the money/deletion deny list still applies per-job at
        // admit time; load only refuses letting a seat's own key ever reach it).
        let bobby_ok = r#"{"classes":[{"name":"land","job_names":["pay/*"],"source_dir":"/x","approver":"bobby","allow":["uncontained","agent"],"max_timeout_secs":1800,"expires":"2026-12-27T00:00:00Z"}]}"#;
        assert!(Policy::parse(bobby_ok.as_bytes(), now).is_ok());
    }

    #[test]
    fn a_class_refuses_expires_more_than_30_days_out_or_a_retired_source_dir_or_empty_seats() {
        let now = crate::clock::parse_iso("2026-12-13T00:00:00Z").unwrap();
        let far = class_json(r#""#).replace("SRC", "/x").replace("2026-12-27T00:00:00Z", "2027-06-01T00:00:00Z");
        assert!(Policy::parse(far.as_bytes(), now).unwrap_err().to_string().contains("30 days"));
        let retired = class_json("").replace("SRC", "/x/retired");
        assert!(Policy::parse(retired.as_bytes(), now).unwrap_err().to_string().contains("retired"));
        let empty_seats = r#"{"classes":[{"name":"land","job_names":["land/*"],"source_dir":"/x","approver":{"seats":[]},"allow":[],"max_timeout_secs":1800,"expires":"2026-12-27T00:00:00Z"}]}"#;
        assert!(Policy::parse(empty_seats.as_bytes(), now).unwrap_err().to_string().contains("seats"));
    }

    #[test]
    fn a_class_covers_a_matching_script_under_its_source_dir_with_an_allowed_widening() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("fleet-decisions");
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("LAND-home.sh");
        std::fs::write(&script, "#!/bin/sh\necho land\n").unwrap();
        let src = dir.to_str().unwrap().replace('\\', "/");
        let p = Policy::parse(class_json("").replace("SRC", &src).as_bytes(), crate::clock::parse_iso("2026-12-13T00:00:00Z").unwrap()).unwrap();
        let now = crate::clock::parse_iso("2026-12-13T00:00:00Z").unwrap();
        let mut j = job(manifest());
        j.name = "land/home".into();
        j.manifest.boundary = Boundary::Session;
        j.manifest.agent = true;
        let path = script.to_str().unwrap().to_string();
        let c = p.class_for(&j, Some(&path), now).expect("the class should cover it");
        assert_eq!(c.name, "land");
        assert_eq!(p.class_for(&j, None, now), None, "with no recorded script path, nothing matches");

        let mut outside = j.clone();
        outside.name = "land/other".into();
        let elsewhere = t.path().join("elsewhere.sh");
        std::fs::write(&elsewhere, "echo hi").unwrap();
        assert_eq!(p.class_for(&outside, Some(elsewhere.to_str().unwrap()), now), None, "outside source_dir, nothing matches");

        let mut expired = j.clone();
        assert_eq!(p.class_for(&expired, Some(&path), crate::clock::parse_iso("2026-12-28T00:00:00Z").unwrap()), None, "past expires, nothing matches");
        expired.name = "pay/home".into();
        assert_eq!(p.class_for(&expired, Some(&path), now), None, "a money-prefixed name is never covered");

        let mut secret = j.clone();
        secret.manifest.secrets = vec!["op-item".into()];
        assert_eq!(p.class_for(&secret, Some(&path), now), None, "a secret is never covered");

        let mut network = j.clone();
        network.manifest.network = true;
        assert_eq!(p.class_for(&network, Some(&path), now), None, "network is not in allow, so it is not covered");
    }

    #[test]
    fn explain_says_why_the_name_matching_class_refuses_or_is_silent_on_an_unmatched_name() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("fleet-decisions");
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("LAND-home.sh");
        std::fs::write(&script, "#!/bin/sh\necho land\n").unwrap();
        let src = dir.to_str().unwrap().replace('\\', "/");
        let now = crate::clock::parse_iso("2026-12-13T00:00:00Z").unwrap();
        let p = Policy::parse(class_json("").replace("SRC", &src).as_bytes(), now).unwrap();

        let mut j = job(manifest());
        j.name = "land/home".into();
        j.manifest.boundary = Boundary::Session;
        j.manifest.agent = true;
        // Name matches, and the job is actually admitted: explain and class_for agree.
        assert_eq!(p.explain(&j, Some(script.to_str().unwrap()), now).unwrap().unwrap().name, "land");

        // Name matches but the job is not admitted (a secret): explain says why.
        let mut secret = j.clone();
        secret.manifest.secrets = vec!["op-item".into()];
        let e = p.explain(&secret, Some(script.to_str().unwrap()), now).unwrap().unwrap_err();
        assert!(e.contains("secret"), "{e}");

        // No class's job_names even match this name: explain has nothing to say.
        let mut unmatched = j.clone();
        unmatched.name = "post/home".into();
        assert!(p.explain(&unmatched, Some(script.to_str().unwrap()), now).is_none());
    }

    /// `requirements/sample-policy.json` (for home to render into the nix store) parses at the moment it was
    /// written, 14 days before its classes' `expires`: a fixed historical `now`, not the real clock, so this
    /// never starts failing as the calendar moves past `expires` (parse only bounds how far out `expires` may
    /// be set; whether a class is expired right now is a `class_for` question, not a `parse` one).
    #[test]
    fn the_sample_policy_file_parses() {
        let bytes = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("requirements/sample-policy.json")).unwrap();
        let now = crate::clock::parse_iso("2026-12-13T00:00:00Z").unwrap();
        let p = Policy::parse(bytes.as_bytes(), now).unwrap();
        assert_eq!(p.classes.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["land", "publish", "post"]);
    }
}
