//! Per-job secrets. A manifest names 1Password *items*; praxis resolves them only after the job is
//! signed and about to start, hands each to the child as one environment variable, and scrubs the exact
//! values out of the output. A secret is never written to a file, the journal, a Run or facto, and the
//! agent that queued the job never sees it (it only names the item). The sandbox profile also denies
//! reading other processes' environment (`process-info*`), so a sibling cannot lift it from `ps -E`.
use crate::chitin::resolve_tool;
use crate::model::Job;
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::process::{Command, Stdio};

pub trait SecretSource {
    /// The value of one named item. Err carries a reason and never the value.
    fn get(&self, item: &str) -> Result<String>;
}

/// `PRAXIS_SECRET_<ITEM>`: upper-cased, anything not [A-Z0-9] becomes `_`.
pub fn env_name(item: &str) -> String {
    let body: String = item.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    format!("PRAXIS_SECRET_{body}")
}

/// Resolves every secret a job names, or fails naming the item (never a value). Call only after the job
/// is approved: an unapproved job must not make 1Password prompt.
pub fn resolve(job: &Job, src: &dyn SecretSource) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for item in &job.manifest.secrets {
        let v = src.get(item).map_err(|e| anyhow!("secret item {item}: {e}"))?;
        if v.is_empty() {
            bail!("secret item {item} resolved to an empty value");
        }
        out.insert(item.clone(), v);
    }
    // Two items whose names map to one variable would silently shadow each other.
    let mut seen = BTreeMap::new();
    for item in out.keys() {
        if let Some(prev) = seen.insert(env_name(item), item.clone()) {
            bail!("secret items {prev} and {item} would both be {}", env_name(item));
        }
    }
    Ok(out)
}

/// Replaces every occurrence of each secret value (4+ chars) with `***`. Longest first, so a value that
/// contains another is removed whole.
pub fn scrub(line: &str, secrets: &BTreeMap<String, String>) -> String {
    // Output is scrubbed one line at a time, so a multi-line value (a key file) is also removed line by line.
    let mut vals: Vec<&str> = secrets.values().flat_map(|v| std::iter::once(v.as_str()).chain(v.lines())).filter(|v| v.chars().count() >= 4).collect();
    vals.sort_by_key(|v| std::cmp::Reverse(v.len()));
    let mut s = line.to_string();
    for v in vals {
        s = s.replace(v, "***");
    }
    s
}

/// A node with no secret source (orthrus until a per-job service account exists): every item is refused
/// with the reason, so a job that names a secret fails clearly and never reaches 1Password.
pub struct Refuse(pub String);

impl SecretSource for Refuse {
    fn get(&self, _item: &str) -> Result<String> {
        bail!("{}", self.0)
    }
}

/// `op read op://<vault>/<item>/credential`, run with a fixed environment: HOME and the caller's
/// `OP_*` variables (a service-account token, or the desktop-app session), nothing else, and `op`
/// found in praxis's own tool dirs.
///
/// ASSUMPTION, unverified: items live in one vault (`PRAXIS_OP_VAULT`, default `Praxis`) and the secret
/// is in the field `credential`. Both are the first thing to check against the real 1Password layout.
pub struct OpCli {
    pub home: String,
    pub vault: String,
    pub caller_env: BTreeMap<String, String>,
}

impl OpCli {
    pub fn reference(&self, item: &str) -> String {
        format!("op://{}/{}/credential", self.vault, item)
    }
}

impl SecretSource for OpCli {
    fn get(&self, item: &str) -> Result<String> {
        let op = resolve_tool("op", &self.home).ok_or_else(|| anyhow!("the 1Password CLI (op) was not found"))?;
        let mut cmd = Command::new(op);
        cmd.args(["read", "--no-newline", &self.reference(item)]).env_clear().env("HOME", &self.home).stdin(Stdio::null());
        for (k, v) in &self.caller_env {
            if k.starts_with("OP_") {
                cmd.env(k, v);
            }
        }
        let out = cmd.output().map_err(|e| anyhow!("could not start op: {e}"))?;
        if !out.status.success() {
            // op's stderr describes the failure ("item not found", "not signed in"); it does not contain the value.
            bail!("op read failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::fold::tests::job;

    pub struct Fake(pub BTreeMap<String, String>);
    impl SecretSource for Fake {
        fn get(&self, item: &str) -> Result<String> {
            self.0.get(item).cloned().ok_or_else(|| anyhow!("not found"))
        }
    }

    fn with_secrets(items: &[&str]) -> Job {
        let mut j = job("0123456789ab", "t", None, false);
        j.manifest.secrets = items.iter().map(|s| s.to_string()).collect();
        j
    }

    #[test]
    fn variable_names_are_derived_from_the_item() {
        assert_eq!(env_name("github-token"), "PRAXIS_SECRET_GITHUB_TOKEN");
        assert_eq!(env_name("tailscale.client"), "PRAXIS_SECRET_TAILSCALE_CLIENT");
    }

    #[test]
    fn only_the_named_items_are_resolved_and_a_missing_one_names_itself() {
        let src = Fake([("a".to_string(), "value-a".to_string()), ("b".to_string(), "value-b".to_string())].into());
        let got = resolve(&with_secrets(&["a"]), &src).unwrap();
        assert_eq!(got.keys().collect::<Vec<_>>(), vec!["a"], "b was not named, so it is not fetched");
        let e = resolve(&with_secrets(&["a", "zzz"]), &src).unwrap_err().to_string();
        assert!(e.contains("zzz") && !e.contains("value-a"), "{e}");
        assert!(resolve(&with_secrets(&[]), &src).unwrap().is_empty());
    }

    #[test]
    fn empty_values_and_colliding_names_are_refused() {
        let src = Fake([("a".to_string(), "".to_string()), ("x-y".to_string(), "1234".to_string()), ("x.y".to_string(), "5678".to_string())].into());
        assert!(resolve(&with_secrets(&["a"]), &src).unwrap_err().to_string().contains("empty"));
        assert!(resolve(&with_secrets(&["x-y", "x.y"]), &src).unwrap_err().to_string().contains("would both be"));
    }

    #[test]
    fn scrub_removes_values_longest_first_and_leaves_short_ones() {
        let s: BTreeMap<String, String> = [("a".to_string(), "hunter2hunter2".to_string()), ("b".to_string(), "hunter2".to_string()), ("c".to_string(), "ab".to_string())].into();
        assert_eq!(scrub("tok=hunter2hunter2 and hunter2 ab", &s), "tok=*** and *** ab");
        assert_eq!(scrub("nothing here", &s), "nothing here");
    }

    #[test]
    fn the_op_reference_is_vault_item_credential() {
        let o = OpCli { home: "/h".into(), vault: "Praxis".into(), caller_env: BTreeMap::new() };
        assert_eq!(o.reference("github-token"), "op://Praxis/github-token/credential");
    }
}
