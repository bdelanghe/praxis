//! The `vm` (Lima) and `remote` (ssh) boundaries. Both run the job on another machine from the same
//! launcher shape:
//!
//!   <limactl shell | ssh> <target> -- /usr/bin/env -i K=V ... <interpreter> -s      (script on stdin)
//!
//! - The job's environment is built here from the manifest and passed with `env -i`, so nothing else of the target's
//!   login environment reaches it. A `remote` job takes three variables from that login on purpose: HOME, USER and
//!   LOGNAME (`env::TARGET_LOGIN_VARS`), each only when the manifest does not set it. A `vm` job takes none.
//! - The script and every secret travel on stdin, never in argv: argv is visible in `ps` on both ends.
//!   Secrets arrive as `export NAME='value'` lines ahead of the script, so they exist only in the shell's
//!   memory on the target, never in a file. (The job can no longer read its own script from stdin; none
//!   of ours need to.)
//! - The local launcher (ssh, limactl) gets a fixed environment: HOME, USER, LOGNAME, TMPDIR, the
//!   transport credentials it needs (`SSH_AUTH_SOCK`, `LIMA_HOME`) and a fixed PATH. Never the job's
//!   secrets, never the caller's PATH.
//! - Output and exit come back as the launcher's stdout, stderr and exit status, which run.rs records
//!   as facts exactly like a local run. An exit of 255 usually means ssh/limactl itself failed.
//!
//! ASSUMPTIONS, unverified against a real Lima/exe-host: `limactl shell` quotes each argument for the
//! guest's shell (as its `shellescape.QuoteCommand` does), so argv is passed as separate arguments; ssh
//! joins its arguments and re-parses them remotely, so the remote command is ONE pre-quoted string.
//! Store paths in the manifest's PATH are the target's paths and must exist there: if they do not, the
//! job fails and the Run says so.
use crate::env::session_path;
use crate::model::Boundary;
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub struct Launch {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Secrets prelude followed by the script.
    pub stdin: Vec<u8>,
    /// Environment of the local launcher process.
    pub env: BTreeMap<String, String>,
}

/// Debug that never prints the stdin payload (the script and secrets) or the launcher env.
impl std::fmt::Debug for Launch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Launch").field("program", &self.program).field("args", &self.args).field("stdin", &format_args!("<{} bytes redacted>", self.stdin.len())).field("env", &format_args!("<{} vars redacted>", self.env.len())).finish()
    }
}

/// POSIX single-quote quoting: safe for any bytes except NUL.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn valid_name(k: &str) -> bool {
    !k.is_empty() && k.chars().next().map_or(false, |c| c.is_ascii_alphabetic() || c == '_') && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Finds a tool by name given HOME; `chitin::resolve_tool` in production, a fake in tests.
pub type Resolver<'a> = &'a dyn Fn(&str, &str) -> Option<PathBuf>;

#[allow(clippy::too_many_arguments)]
pub fn plan(boundary: Boundary, target: &str, interpreter: &str, job_env: &BTreeMap<String, String>, secrets: &BTreeMap<String, String>, script: &[u8], caller: &BTreeMap<String, String>, resolve: Resolver) -> Result<Launch> {
    let home = caller.get("HOME").cloned().unwrap_or_default();
    // env -i K=V ... interpreter -s
    let mut remote_argv: Vec<String> = vec!["/usr/bin/env".into(), "-i".into()];
    for (k, v) in job_env {
        if !valid_name(k) {
            bail!("environment name {k:?} is not a valid variable name");
        }
        if v.contains('\0') {
            bail!("environment value for {k} contains NUL");
        }
        remote_argv.push(format!("{k}={v}"));
    }
    remote_argv.push(interpreter.into());
    remote_argv.push("-s".into());

    let mut stdin = Vec::new();
    for (item, value) in secrets {
        if value.contains('\0') {
            bail!("secret {item} contains NUL");
        }
        stdin.extend_from_slice(format!("export {}={}\n", crate::secrets::env_name(item), sh_quote(value)).as_bytes());
    }
    stdin.extend_from_slice(script);

    let mut env = BTreeMap::new();
    for k in ["HOME", "USER", "LOGNAME", "TMPDIR", "SSH_AUTH_SOCK", "LIMA_HOME"] {
        if let Some(v) = caller.get(k) {
            env.insert(k.to_string(), v.clone());
        }
    }
    env.insert("PATH".into(), session_path(&home));

    let (tool, args) = match boundary {
        Boundary::Vm => {
            let mut a: Vec<String> = ["shell", "--workdir", "/tmp"].iter().map(|s| s.to_string()).collect();
            a.push(target.into());
            a.push("--".into());
            a.extend(remote_argv);
            ("limactl", a)
        }
        Boundary::Remote => {
            // The target's own login vars (env::TARGET_LOGIN_VARS), unquoted so the target's shell expands them: the
            // only words not passed through sh_quote, and their text is fixed here, never from the job.
            let login = crate::env::TARGET_LOGIN_VARS.iter().filter(|k| !job_env.contains_key(**k)).map(|k| format!("{k}=\"${k}\""));
            let quoted = remote_argv.iter().map(|a| sh_quote(a));
            let cmd = quoted.clone().take(2).chain(login).chain(quoted.skip(2)).collect::<Vec<_>>().join(" ");
            let a: Vec<String> = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=yes"].iter().map(|s| s.to_string()).chain([target.to_string(), cmd]).collect();
            ("ssh", a)
        }
        b => return Err(anyhow!("boundary {} is not a remote boundary", b.as_str())),
    };
    let program = resolve(tool, &home).ok_or_else(|| anyhow!("{tool} was not found in the fixed tool dirs (set PRAXIS_{})", tool.to_uppercase()))?;
    Ok(Launch { program, args, stdin, env })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller() -> BTreeMap<String, String> {
        [("HOME", "/h"), ("USER", "u"), ("SSH_AUTH_SOCK", "/tmp/agent.sock"), ("OP_SERVICE_ACCOUNT_TOKEN", "tok"), ("PATH", "/evil")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }
    fn env() -> BTreeMap<String, String> {
        [("PATH", "/nix/store/a/bin"), ("HOME", "/h"), ("NOTE", "it's \"quoted\" $(x) `y`; z")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }
    fn fake(t: &str, _home: &str) -> Option<PathBuf> {
        Some(PathBuf::from(format!("/fake/bin/{t}")))
    }

    #[test]
    fn debug_output_never_shows_the_script_or_secrets() {
        let secrets: BTreeMap<String, String> = [("op-item".to_string(), "hunter2-value".to_string())].into();
        let l = plan(Boundary::Remote, "h", "/bin/sh", &env(), &secrets, b"echo the-script-body\n", &caller(), &fake).unwrap();
        let d = format!("{l:?}");
        assert!(!d.contains("hunter2") && !d.contains("the-script-body") && !d.contains("agent.sock"), "{d}");
        assert!(d.contains("redacted"));
    }

    #[test]
    fn a_remote_job_takes_home_user_and_logname_from_the_targets_login_unless_signed() {
        let mut job_env: BTreeMap<String, String> = [("PATH", "/usr/bin:/bin")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let l = plan(Boundary::Remote, "me@box.example", "/bin/bash", &job_env, &BTreeMap::new(), b"true\n", &caller(), &fake).unwrap();
        let cmd = l.args.last().unwrap();
        assert_eq!(cmd, "'/usr/bin/env' '-i' HOME=\"$HOME\" USER=\"$USER\" LOGNAME=\"$LOGNAME\" 'PATH=/usr/bin:/bin' '/bin/bash' '-s'");
        assert!(!cmd.contains("/h") && !cmd.contains("TMPDIR"), "nothing of the caller's login: {cmd}");
        job_env.insert("HOME".into(), "/srv/$job".into());
        let cmd = plan(Boundary::Remote, "h", "/bin/bash", &job_env, &BTreeMap::new(), b"true\n", &caller(), &fake).unwrap().args.last().unwrap().clone();
        assert!(cmd.contains("'HOME=/srv/$job'") && !cmd.contains("HOME=\"$HOME\"") && cmd.contains("USER=\"$USER\""), "a signed HOME is literal: {cmd}");
        let vm = plan(Boundary::Vm, "lima", "/bin/bash", &job_env, &BTreeMap::new(), b"true\n", &caller(), &fake).unwrap();
        assert!(!vm.args.iter().any(|a| a.contains("$USER")), "vm is unchanged: {:?}", vm.args);
    }

    #[test]
    fn quoting_survives_every_awkward_byte() {
        assert_eq!(sh_quote("plain"), "'plain'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        assert_eq!(sh_quote(""), "''");
        assert_eq!(sh_quote("$(rm -rf ~) `id` ; &&\n"), "'$(rm -rf ~) `id` ; &&\n'");
    }

    #[test]
    fn secrets_and_script_go_on_stdin_never_in_argv_or_the_launcher_env() {
        let secrets: BTreeMap<String, String> = [("op-item".to_string(), "pa'ss word".to_string())].into();
        let l = plan(Boundary::Remote, "me@exe-host", "/bin/bash", &env(), &secrets, b"echo hi\n", &caller(), &fake).unwrap();
        let argv = l.args.join(" ");
        assert!(!argv.contains("pa'ss") && !argv.contains("ss word"), "no secret in argv: {argv}");
        assert!(l.env.values().all(|v| !v.contains("pa'ss word")), "no secret in the launcher env");
        let stdin = String::from_utf8(l.stdin).unwrap();
        assert_eq!(stdin, "export PRAXIS_SECRET_OP_ITEM='pa'\\''ss word'\necho hi\n");
    }

    #[test]
    fn the_launcher_env_is_fixed_and_the_target_is_one_argument() {
        let l = plan(Boundary::Remote, "me@exe-host", "/bin/bash", &env(), &BTreeMap::new(), b"", &caller(), &fake).unwrap();
        assert_eq!(l.env.keys().cloned().collect::<Vec<_>>(), vec!["HOME", "PATH", "SSH_AUTH_SOCK", "USER"]);
        assert!(l.env["PATH"].starts_with("/h/.local/bin:"), "fixed PATH, not the caller's /evil: {}", l.env["PATH"]);
        assert!(l.args.contains(&"BatchMode=yes".to_string()) && l.args.contains(&"StrictHostKeyChecking=yes".to_string()));
        let i = l.args.iter().position(|a| a == "me@exe-host").unwrap();
        assert_eq!(l.args.len(), i + 2, "target then exactly one command string");
        let cmd = &l.args[i + 1];
        assert!(cmd.starts_with("'/usr/bin/env' '-i' "), "{cmd}");
        assert!(cmd.contains("'NOTE=it'\\''s \"quoted\" $(x) `y`; z'"), "{cmd}");
        assert!(cmd.ends_with("'/bin/bash' '-s'"), "{cmd}");
    }

    #[test]
    fn lima_gets_separate_arguments_after_the_instance() {
        let l = plan(Boundary::Vm, "praxis-sandbox", "/bin/bash", &env(), &BTreeMap::new(), b"", &caller(), &fake).unwrap();
        assert_eq!(l.program, PathBuf::from("/fake/bin/limactl"));
        assert_eq!(&l.args[..5], ["shell", "--workdir", "/tmp", "praxis-sandbox", "--"]);
        assert_eq!(&l.args[5..7], ["/usr/bin/env", "-i"]);
        assert!(l.args.contains(&"NOTE=it's \"quoted\" $(x) `y`; z".to_string()), "no quoting layer of ours: {:?}", l.args);
        assert_eq!(&l.args[l.args.len() - 2..], ["/bin/bash", "-s"]);
    }

    #[test]
    fn bad_names_and_local_boundaries_are_refused() {
        let mut e = env();
        e.insert("BAD NAME".into(), "x".into());
        assert!(plan(Boundary::Remote, "h", "/bin/sh", &e, &BTreeMap::new(), b"", &caller(), &fake).is_err());
        assert!(plan(Boundary::Sandbox, "h", "/bin/sh", &env(), &BTreeMap::new(), b"", &caller(), &fake).is_err());
        assert!(plan(Boundary::Remote, "h", "/bin/sh", &env(), &BTreeMap::new(), b"", &caller(), &|_, _| None).unwrap_err().to_string().contains("not found"));
    }
}
