//! Job names: the fleet's one naming rule, fleet:job-name/1. Praxis keeps no copy of it: it reads the
//! shared spec file the runner reads (start-run.sh and runs.sh, through job-name.sh), at
//! `$PRAXIS_JOB_NAME_SPEC`, default `~/.local/state/fleet-decisions/job-name.spec.json`.
//!
//! The length limit comes from the file. The pattern and the declare line are matched by hand (praxis takes
//! no regex dependency), so the file's pattern must be the one this matcher implements: if the shared spec
//! changes it, praxis refuses names (fails closed) until this file is updated, rather than enforce a rule
//! the spec no longer says.
//!
//! A name is a job's declared, stable identity: versions of one job share it, and each run keeps its own
//! id. Praxis enforces the spec's rules at queue (unique: one open job per name) and in the run gate
//! (one live run per name).
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const SPEC_ID: &str = "fleet:job-name/1";
/// The pattern the hand matcher implements.
pub const IMPLEMENTED_PATTERN: &str = "^[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9-]*)*$";
/// The declare line the hand reader implements: `# job: <name>`.
pub const IMPLEMENTED_DECLARE: &str = "^# job: ([^ ]+) *$";
const DECLARE_PREFIX: &str = "# job: ";

/// What praxis uses from the shared spec file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub path: PathBuf,
    pub max_len: usize,
    pub declare_within: usize,
    pub unique: bool,
    pub one_live_per_name: bool,
}

/// `$PRAXIS_JOB_NAME_SPEC`, else the shared file beside the runner scripts.
pub fn spec_path(home: &str) -> PathBuf {
    std::env::var("PRAXIS_JOB_NAME_SPEC").map(PathBuf::from).unwrap_or_else(|_| Path::new(home).join(".local/state/fleet-decisions/job-name.spec.json"))
}

pub fn load(path: &Path) -> Result<Spec, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read the shared job-name spec {}: {e}", path.display()))?;
    parse(&text, path)
}

pub fn parse(text: &str, path: &Path) -> Result<Spec, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("the job-name spec {} is not JSON: {e}", path.display()))?;
    let at = path.display();
    if v["$id"] != SPEC_ID {
        return Err(format!("{at} is not {SPEC_ID} (its $id is {})", v["$id"]));
    }
    if v["pattern"] != IMPLEMENTED_PATTERN {
        return Err(format!("the job-name pattern in {at} is now {}; praxis implements {IMPLEMENTED_PATTERN} and refuses names until it is updated to match", v["pattern"]));
    }
    if v["x-declare"]["line"] != IMPLEMENTED_DECLARE {
        return Err(format!("the declare line in {at} is now {}; praxis implements {IMPLEMENTED_DECLARE} and refuses names until it is updated to match", v["x-declare"]["line"]));
    }
    let num = |p: &Value, what: &str| p.as_u64().map(|n| n as usize).ok_or_else(|| format!("{at} has no {what}"));
    Ok(Spec {
        path: path.to_path_buf(),
        max_len: num(&v["maxLength"], "maxLength")?,
        declare_within: num(&v["x-declare"]["declareWithinLines"], "x-declare.declareWithinLines")?,
        unique: v["x-unique"] == true,
        one_live_per_name: v["x-oneLivePerName"] == true,
    })
}

fn segment_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let ok = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    b.first().map_or(false, ok) && b.iter().all(|c| ok(c) || *c == b'-')
}

/// A structural guard that needs no spec: a name can never add a line or a field to the signed text.
/// `Job::validate` uses it, so a node without the spec file still loads and runs a signed named job.
pub fn safe(name: &str) -> bool {
    name.chars().all(|c| c.is_ascii_graphic())
}

impl Spec {
    pub fn check(&self, name: &str) -> Result<(), String> {
        if name.is_empty() {
            return Err(format!("a job declares a name ({SPEC_ID}, e.g. land/home)"));
        }
        if name.len() > self.max_len || !name.split('/').all(segment_ok) {
            return Err(format!("job name {name:?} does not match {SPEC_ID} ({}): {IMPLEMENTED_PATTERN}, at most {} characters", self.path.display(), self.max_len));
        }
        Ok(())
    }

    /// The name a script declares (`# job: <name>` within the spec's first lines), else the spec's
    /// fallback: the file name, lowercased, without .sh. Not checked here: `check` refuses a bad one.
    pub fn declared(&self, script: &str, file_stem: &str) -> String {
        self.declared_line(script).unwrap_or_else(|| file_stem.to_lowercase())
    }

    /// Only the name a script declares on its `# job: <name>` line within the spec's first lines; no fallback.
    /// Not checked here either.
    pub fn declared_line(&self, script: &str) -> Option<String> {
        script
            .lines()
            .take(self.declare_within)
            .find_map(|l| l.strip_prefix(DECLARE_PREFIX).map(|n| n.trim_end_matches(' ')).filter(|n| !n.is_empty() && !n.contains(' ')))
            .map(str::to_string)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;

    /// A spec written by the test, not a copy of the shared file: it states only what praxis reads, and
    /// the cases below change it to show praxis follows the file it is given.
    pub fn spec_json() -> Value {
        json!({ "$id": SPEC_ID, "pattern": IMPLEMENTED_PATTERN, "maxLength": 64, "x-declare": { "line": IMPLEMENTED_DECLARE, "declareWithinLines": 20 }, "x-unique": true, "x-oneLivePerName": true })
    }
    pub fn spec() -> Spec {
        parse(&spec_json().to_string(), Path::new("test-spec.json")).unwrap()
    }

    /// A fresh valid name for fixtures, so unrelated jobs in one test never share one.
    pub fn fresh() -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        format!("test/job-{}", N.fetch_add(1, Ordering::Relaxed))
    }

    #[test]
    fn names_outside_the_pattern_are_refused() {
        let s = spec();
        for ok in ["land/home", "a", "0", "post/reviews", "a-b/c-d/e", "x-", "land/cake-e"] {
            assert!(s.check(ok).is_ok(), "{ok}");
        }
        let long = "a".repeat(65);
        for bad in ["", "Land/home", "land/", "/land", "-x", "a//b", "a b", "a\n", "a_b", "a.sh", "land/-x", long.as_str()] {
            assert!(s.check(bad).is_err(), "{bad:?}");
        }
        assert!(s.check(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn praxis_follows_the_file_it_reads_and_fails_closed_on_a_rule_it_does_not_implement() {
        let mut v = spec_json();
        v["maxLength"] = json!(10);
        let short = parse(&v.to_string(), Path::new("s")).unwrap();
        assert!(short.check("land/home").is_ok() && short.check("land/home-x").is_err(), "the limit is the file's");
        let mut changed = spec_json();
        changed["pattern"] = json!("^[a-z]+$");
        assert!(parse(&changed.to_string(), Path::new("s")).unwrap_err().contains("refuses names until"));
        let mut declare = spec_json();
        declare["x-declare"]["line"] = json!("^# name: (.+)$");
        assert!(parse(&declare.to_string(), Path::new("s")).is_err());
        let mut other = spec_json();
        other["$id"] = json!("fleet:job-name/2");
        assert!(parse(&other.to_string(), Path::new("s")).is_err());
        assert!(load(Path::new("/nonexistent/job-name.spec.json")).unwrap_err().contains("cannot read the shared job-name spec"));
    }

    #[test]
    fn a_script_declares_its_name_or_falls_back_to_its_file_name() {
        let s = spec();
        assert_eq!(s.declared("#!/bin/sh\n# job: land/home\nset -e\n", "LAND-home-2026"), "land/home");
        assert_eq!(s.declared("#!/bin/sh\n# job: land/home  \n", "x"), "land/home");
        assert_eq!(s.declared("#!/bin/sh\nset -e\n", "Switch-Orthrus"), "switch-orthrus");
        let late = format!("{}# job: too/late\n", "#\n".repeat(20));
        assert_eq!(s.declared(&late, "early"), "early");
        assert_eq!(s.declared("# job: two words\n", "f"), "f");
    }

    #[test]
    fn the_guard_keeps_names_on_one_line() {
        assert!(safe("land/home") && safe(""));
        assert!(!safe("a\nb") && !safe("a b") && !safe("ü"));
    }
}
