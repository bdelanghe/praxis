//! The environment a job gets. Built from the manifest alone: the caller's PATH is never read, so a job
//! launched from Basis, Ghostty, a LaunchAgent or a seat sees the same thing (the 2026-11-07 failure:
//! `gh` and `chitin` not found because the launcher had no login PATH).
use crate::digest::canonical_digest;
use crate::model::{Boundary, Manifest};
use std::collections::BTreeMap;

/// The only caller variables a job inherits, by name.
pub const BASE_VARS: [&str; 4] = ["HOME", "USER", "LOGNAME", "TMPDIR"];

/// For a `remote` job these come from the target's own login (`remote::plan` passes `K="$K"`, expanded by the
/// target's shell), not from the caller: the Mac's /Users/... HOME and /var/folders TMPDIR do not exist on a Linux
/// box such as a Planar one. TMPDIR is not passed at all, so the target's tools use their own default. A manifest
/// var of the same name still wins (it is signed).
pub const TARGET_LOGIN_VARS: [&str; 3] = ["HOME", "USER", "LOGNAME"];

/// For a `session` job (legacy scripts, things that truly need Bobby's session) there is no pinned closure;
/// it gets this fixed login-style PATH, the same one fleet-run had to be patched with.
pub fn session_path(home: &str) -> String {
    format!("{home}/.local/bin:{home}/.nix-profile/bin:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin")
}

/// Candidate dirs praxis itself searches for the tools it calls (chitin, op, nix, limactl): also fixed.
pub fn tool_dirs(home: &str) -> Vec<String> {
    session_path(home).split(':').map(String::from).collect()
}

/// The caller's ssh agent socket, for a job whose signed manifest asks for it (`agent`), and only when it is an
/// absolute path to a socket that exists. The path to the socket, never a key file: the key stays in the agent.
pub fn agent_socket(m: &Manifest, caller: &BTreeMap<String, String>) -> Option<String> {
    use std::os::unix::fs::FileTypeExt;
    if !m.agent {
        return None;
    }
    caller.get("SSH_AUTH_SOCK").filter(|p| p.starts_with('/') && std::fs::metadata(p).map_or(false, |md| md.file_type().is_socket())).cloned()
}

pub fn build_env(m: &Manifest, caller: &BTreeMap<String, String>, inputs: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut e = BTreeMap::new();
    // A remote job inherits none of the caller's: see TARGET_LOGIN_VARS.
    for k in BASE_VARS.into_iter().filter(|_| m.boundary != Boundary::Remote) {
        if let Some(v) = caller.get(k) {
            e.insert(k.to_string(), v.clone());
        }
    }
    if let Some(sock) = agent_socket(m, caller) {
        e.insert("SSH_AUTH_SOCK".into(), sock);
    }
    let home = caller.get("HOME").cloned().unwrap_or_default();
    let path = if m.boundary == Boundary::Session && m.path.is_empty() { session_path(&home) } else { m.path.join(":") };
    e.insert("PATH".into(), path);
    for (k, v) in &m.vars {
        e.insert(k.clone(), v.clone());
    }
    for (k, v) in inputs {
        e.insert(format!("PRAXIS_INPUT_{k}"), v.clone());
    }
    e
}

/// A digest of the environment with input values blanked, so a Run records which environment it had
/// without storing what Bobby typed.
pub fn env_digest(env: &BTreeMap<String, String>) -> String {
    let shown: BTreeMap<&String, &str> = env.iter().map(|(k, v)| (k, if k.starts_with("PRAXIS_INPUT_") { "<input>" } else { v.as_str() })).collect();
    canonical_digest(&serde_json::to_value(shown).expect("map of strings"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(b: Boundary, path: &[&str]) -> Manifest {
        Manifest { boundary: b, reason: Some("r".into()), flake: None, path: path.iter().map(|s| s.to_string()).collect(), vars: BTreeMap::new(), network: false, mounts: vec![], secrets: vec![], inputs: vec![], effect: "e".into(), undo: Some("u".into()), undo_script_sha256: None, timeout_secs: 5, target: None, requires: None, data: None, runs_on: None, dry_mode: false, args: vec![], agent: false, start_on_sign: None }
    }
    fn caller(path: &str) -> BTreeMap<String, String> {
        [("PATH", path), ("HOME", "/Users/x"), ("USER", "x"), ("SSH_AUTH_SOCK", "/tmp/agent"), ("OP_SERVICE_ACCOUNT_TOKEN", "secret"), ("AWS_SECRET_ACCESS_KEY", "s")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn the_callers_path_never_reaches_a_job() {
        let man = m(Boundary::None, &["/nix/store/a-t/bin", "/nix/store/b-u/bin"]);
        for p in ["", "/evil/bin", "/usr/bin:/bin"] {
            let e = build_env(&man, &caller(p), &BTreeMap::new());
            assert_eq!(e["PATH"], "/nix/store/a-t/bin:/nix/store/b-u/bin", "caller PATH={p:?}");
        }
    }

    #[test]
    fn only_named_caller_vars_are_inherited() {
        let e = build_env(&m(Boundary::None, &["/nix/store/a/bin"]), &caller("/x"), &BTreeMap::new());
        assert_eq!(e.keys().cloned().collect::<Vec<_>>(), vec!["HOME", "PATH", "USER"]);
        assert!(!e.contains_key("OP_SERVICE_ACCOUNT_TOKEN") && !e.contains_key("SSH_AUTH_SOCK"));
    }

    #[test]
    fn the_agent_socket_reaches_a_job_only_when_signed_for_and_there() {
        // A stand-in agent: a socket nobody answers on. No key exists anywhere in this test.
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("agent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let file = d.path().join("id_ed25519");
        std::fs::write(&file, "not a key").unwrap();
        let with_sock = |p: &std::path::Path| {
            let mut c = caller("/x");
            c.insert("SSH_AUTH_SOCK".into(), p.to_string_lossy().into());
            c
        };
        let mut signed = m(Boundary::None, &["/nix/store/a/bin"]);
        signed.agent = true;
        let e = build_env(&signed, &with_sock(sock.as_path()), &BTreeMap::new());
        assert_eq!(e["SSH_AUTH_SOCK"].as_str(), sock.to_str().unwrap());
        assert_eq!(e.keys().cloned().collect::<Vec<_>>(), vec!["HOME", "PATH", "SSH_AUTH_SOCK", "USER"], "the socket and nothing else of the caller's");
        assert!(!e.contains_key("OP_SERVICE_ACCOUNT_TOKEN") && !e.contains_key("AWS_SECRET_ACCESS_KEY"));
        // not signed for it: stripped, as before
        assert!(!build_env(&m(Boundary::None, &["/nix/store/a/bin"]), &with_sock(sock.as_path()), &BTreeMap::new()).contains_key("SSH_AUTH_SOCK"));
        // signed for it, but no socket there: a key file, a missing path, a relative path, or nothing set
        for p in [file.clone(), d.path().join("gone.sock"), std::path::PathBuf::from("agent.sock")] {
            assert!(!build_env(&signed, &with_sock(p.as_path()), &BTreeMap::new()).contains_key("SSH_AUTH_SOCK"), "{p:?}");
        }
        let mut unset = caller("/x");
        unset.remove("SSH_AUTH_SOCK");
        assert_eq!(agent_socket(&signed, &unset), None);
    }

    #[test]
    fn a_remote_job_inherits_no_caller_login_var_but_a_signed_var_still_counts() {
        let mut man = m(Boundary::Remote, &["/usr/bin"]);
        let e = build_env(&man, &caller("/x"), &BTreeMap::new());
        for k in BASE_VARS {
            assert!(!e.contains_key(k), "{k} of the Mac must not reach a remote target: {e:?}");
        }
        man.vars.insert("HOME".into(), "/srv/job".into());
        assert_eq!(build_env(&man, &caller("/x"), &BTreeMap::new()).get("HOME").map(String::as_str), Some("/srv/job"));
        let vm = build_env(&m(Boundary::Vm, &["/usr/bin"]), &caller("/x"), &BTreeMap::new());
        assert_eq!(vm.get("HOME").map(String::as_str), Some("/Users/x"), "vm is unchanged");
    }

    #[test]
    fn a_session_job_gets_the_fixed_login_path_whatever_the_caller_had() {
        let e = build_env(&m(Boundary::Session, &[]), &caller(""), &BTreeMap::new());
        assert!(e["PATH"].starts_with("/Users/x/.local/bin:/Users/x/.nix-profile/bin:"));
        assert!(e["PATH"].ends_with(":/usr/sbin:/sbin"));
    }

    #[test]
    fn inputs_become_prefixed_vars_and_stay_out_of_the_digest() {
        let man = m(Boundary::None, &["/nix/store/a/bin"]);
        let a = build_env(&man, &caller("/x"), &[("CLIENT_ID".to_string(), "abc".to_string())].into());
        let b = build_env(&man, &caller("/x"), &[("CLIENT_ID".to_string(), "different".to_string())].into());
        assert_eq!(a["PRAXIS_INPUT_CLIENT_ID"], "abc");
        assert_eq!(env_digest(&a), env_digest(&b));
        assert_ne!(env_digest(&a), env_digest(&build_env(&m(Boundary::None, &["/nix/store/z/bin"]), &caller("/x"), &BTreeMap::new())));
    }
}
