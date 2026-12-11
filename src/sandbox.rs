//! The `sandbox` boundary on macOS: `sandbox-exec -f <profile> <interpreter> <script>`.
//!
//! The profile starts from `(allow default)` and denies, because a deny-default profile for a general
//! shell job is a long list of mach services that is easy to get subtly wrong and impossible to check
//! without running it. What it enforces (last matching rule wins, so denies come first):
//! - writes: only the job's private work/tmp dir and the manifest's `rw` mounts;
//! - reads under $HOME: only the work dir and the manifest's `ro`/`rw` mounts (the nix store and system
//!   paths stay readable, so the pinned tools work);
//! - network: none, unless the manifest says `network`;
//! - other processes' environment and info (where a sibling could read a secret).
//! It does not hide the rest of the machine's non-HOME files; that is the VM boundary's job.
use crate::model::Manifest;
use std::path::Path;
use std::process::{Command, Stdio};

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// SBPL string literal.
fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `home`, `work` and mount paths must already be canonical (no symlinks): the sandbox matches real paths.
pub fn profile(m: &Manifest, home: &str, work: &Path) -> String {
    let work = work.to_string_lossy();
    let mut p = String::from("(version 1)\n(allow default)\n");
    p.push_str("(deny file-write*)\n");
    p.push_str(&format!("(deny file-read* (subpath {}))\n", q(home)));
    p.push_str("(deny process-info* (target others))\n");
    if !m.network {
        p.push_str("(deny network*)\n");
    }
    p.push_str(&format!("(allow file-read* file-write* (subpath {}))\n", q(&work)));
    p.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/dtracehelper\"))\n");
    for mt in &m.mounts {
        if mt.rw {
            p.push_str(&format!("(allow file-read* file-write* (subpath {}))\n", q(&mt.path)));
        } else {
            p.push_str(&format!("(allow file-read* (subpath {}))\n", q(&mt.path)));
        }
    }
    p
}

/// True when this process can run `sandbox-exec` at all (it cannot inside another sandbox, such as a
/// nix build). Tests that need a real sandbox skip when this is false.
pub fn available() -> bool {
    // The probe carries a deny rule: inside nix's darwin build sandbox an allow-only profile applies,
    // but any profile that restricts fails with "sandbox_apply: Operation not permitted".
    Path::new(SANDBOX_EXEC).is_file() && Command::new(SANDBOX_EXEC).args(["-p", "(version 1)(allow default)(deny file-write* (subpath \"/var/empty/praxis-probe\"))", "/usr/bin/true"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map_or(false, |s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Boundary, Mount};
    use std::collections::BTreeMap;

    fn m(network: bool, mounts: Vec<Mount>) -> Manifest {
        Manifest { boundary: Boundary::Sandbox, reason: None, flake: None, path: vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-t/bin".into()], vars: BTreeMap::new(), network, mounts, secrets: vec![], inputs: vec![], effect: "e".into(), undo: Some("u".into()), undo_script_sha256: None, timeout_secs: 5, target: None, requires: None, data: None, runs_on: None, dry_mode: false, args: vec![], agent: false, start_on_sign: None }
    }

    #[test]
    fn network_is_denied_unless_declared() {
        assert!(profile(&m(false, vec![]), "/Users/x", Path::new("/w")).contains("(deny network*)"));
        assert!(!profile(&m(true, vec![]), "/Users/x", Path::new("/w")).contains("(deny network*)"));
    }

    #[test]
    fn denies_come_before_allows_so_the_allows_win() {
        let p = profile(&m(false, vec![Mount { path: "/Users/x/repo".into(), rw: true }]), "/Users/x", Path::new("/Users/x/.local/state/praxis/run"));
        let at = |s: &str| p.find(s).unwrap_or_else(|| panic!("{s} in {p}"));
        assert!(at("(deny file-write*)") < at("(allow file-read* file-write* (subpath \"/Users/x/.local/state/praxis/run\"))"));
        assert!(at("(deny file-read* (subpath \"/Users/x\"))") < at("(allow file-read* file-write* (subpath \"/Users/x/repo\"))"));
    }

    #[test]
    fn ro_mounts_are_readable_not_writable_and_rw_are_both() {
        let p = profile(&m(true, vec![Mount { path: "/Users/x/ro".into(), rw: false }, Mount { path: "/Users/x/rw".into(), rw: true }]), "/Users/x", Path::new("/w"));
        assert!(p.contains("(allow file-read* (subpath \"/Users/x/ro\"))"));
        assert!(!p.contains("file-write* (subpath \"/Users/x/ro\")"));
        assert!(p.contains("(allow file-read* file-write* (subpath \"/Users/x/rw\"))"));
    }

    #[test]
    fn paths_are_escaped_so_they_cannot_inject_rules() {
        let p = profile(&m(true, vec![Mount { path: "/a\") (allow file-write* (subpath \"/".into(), rw: false }]), "/Users/x", Path::new("/w"));
        assert!(p.contains("\\\""), "quotes are escaped: {p}");
        assert_eq!(p.matches("(allow file-write* (subpath \"/\"))").count(), 0, "{p}");
    }

    #[test]
    fn other_processes_are_not_inspectable() {
        assert!(profile(&m(true, vec![]), "/h", Path::new("/w")).contains("(deny process-info* (target others))"));
    }
}
