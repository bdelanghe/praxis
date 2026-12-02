//! Talking to chitin: queue an intent for Bobby's Touch ID, and report a result to the asker.
//! Arguments are built as argv vectors from fields. No shell string and no header parsing exist anywhere
//! on this path, so a parenthesis, quote or newline in a title is just data (the 2026-11-07 failure:
//! a parenthetical in the `# from:` header broke the report).
use crate::approval::intent_text;
use crate::env::tool_dirs;
use crate::model::{Job, Run};
use anyhow::{anyhow, bail, Result};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// chitin's own text limit for a say is generous; stay well under it.
pub const REPORT_MAX: usize = 600;

fn flat(s: &str, max: usize) -> String {
    let t: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() <= max { t } else { format!("{}…", t.chars().take(max - 1).collect::<String>()) }
}

/// Whose signature runs a job, and whose messages in praxis's inbox count as approvals.
pub const SIGNER: &str = "bobby";
/// Where approvals are sent (PRAXIS_CHITIN_TO): home's `approvals` seat (programs/approvals.nix), the daemon seat every
/// signing request goes to. Only bobby may instruct it, its `chitin inbox serve` is always live (so the passkey page has
/// a verifier), and it keeps a ledger of what bobby signed. The runner reads that seat's inbox file.
pub const DEFAULT_TO: &str = "approvals";
/// praxis's own seat, the sender of run reports (PRAXIS_CHITIN_TITLE). Not declared in home yet: reports are opt-in.
pub const DEFAULT_TITLE: &str = "praxis";

pub fn recipient() -> String {
    std::env::var("PRAXIS_CHITIN_TO").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| DEFAULT_TO.into())
}
/// The passkey sign page for one queued intent (PRAXIS_APPROVE_BASE overrides the host).
pub const DEFAULT_APPROVE_BASE: &str = "https://basis.tail556f5b.ts.net";

pub fn title() -> String {
    std::env::var("PRAXIS_CHITIN_TITLE").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| DEFAULT_TITLE.into())
}

/// The intent id from chitin's receipt: `queued <id>: waits for bobby's signature ...`. Only 12 lowercase hex is an id.
pub fn queued_id(receipt: &str) -> Option<String> {
    let id = receipt.lines().find_map(|l| l.strip_prefix("queued "))?.split(':').next()?.trim();
    (id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())).then(|| id.to_string())
}

pub fn approve_url(intent_id: &str) -> String {
    let base = std::env::var("PRAXIS_APPROVE_BASE").ok().filter(|s| s.starts_with("https://")).unwrap_or_else(|| DEFAULT_APPROVE_BASE.into());
    format!("{}/approve/{intent_id}", base.trim_end_matches('/'))
}

/// `chitin say --queue --as bobby <to> <text> --ask .. --why .. --effect .. --undo ..`
/// `to` is the approvals seat: approving sends the signed text there, and the runner reads it from that inbox.
/// The queuer's identity is CHITIN_TITLE, set by the caller (see `queue_env`).
pub fn queue_argv(job: &Job, to: &str) -> Vec<String> {
    let m = &job.manifest;
    let mut a: Vec<String> = ["say", "--queue", "--as", "bobby"].iter().map(|s| s.to_string()).collect();
    a.extend(["--ask".into(), flat(&format!("Run: {}", job.title), 200)]);
    a.extend(["--why".into(), flat(&job.why, 400)]);
    a.extend(["--effect".into(), flat(&format!("{} (runs at boundary {})", m.effect, m.boundary.as_str()), 400)]);
    // chitin's brief takes undo as yes|no|partly plus how (src/pending.ts Brief, how <= 200). A declared undo script is a
    // real undo (yes; running it is its own signed job). Free text is the queuer's own words, which praxis cannot grade,
    // so it is `partly` with the text as the how: never a claim stronger than what was declared.
    let (can, how) = match (&m.undo_script_sha256, &m.undo) {
        (Some(_), t) => ("yes", t.clone().unwrap_or_else(|| "run the undo script shown in the review (a new signed job)".into())),
        (None, Some(t)) => ("partly", t.clone()),
        (None, None) => ("no", String::new()),
    };
    a.extend(["--undo".into(), can.into()]);
    if !how.is_empty() {
        a.extend(["--undo-how".into(), flat(&how, 200)]);
    }
    a.push(to.to_string());
    a.push(intent_text(job));
    a
}

pub fn queue_env(job: &Job) -> Vec<(String, String)> {
    vec![("CHITIN_TITLE".into(), job.asker.clone())]
}

/// The report back to the asker, built from fields.
pub fn report_text(job: &Job, run: &Run) -> String {
    let verdict = if run.succeeded() { "done" } else { "failed" };
    flat(&format!("{verdict}: {} [job {}] {}", job.title, job.id, run.summary), REPORT_MAX)
}

/// `chitin say --as <praxis seat> <asker> <text>`. Never `--as bobby`: the runner is a daemon, and a say as
/// bobby asks for his signature (a Touch ID prompt that takes focus while he types).
pub fn report_argv(job: &Job, run: &Run, from: &str) -> Vec<String> {
    vec!["say".into(), "--as".into(), from.to_string(), job.asker.clone(), report_text(job, run)]
}

/// Finds a tool by searching praxis's own fixed dirs, never the caller's PATH.
pub fn resolve_tool(name: &str, home: &str) -> Option<PathBuf> {
    if let Ok(v) = std::env::var(format!("PRAXIS_{}", name.to_uppercase().replace('-', "_"))) {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Some(p);
        }
    }
    tool_dirs(home).into_iter().map(|d| PathBuf::from(d).join(name)).find(|p| p.is_file())
}

fn run_chitin(home: &str, argv: &[String], env: &[(String, String)]) -> Result<String> {
    let bin = resolve_tool("chitin", home).ok_or_else(|| anyhow!("chitin not found in {:?}; set PRAXIS_CHITIN", tool_dirs(home)))?;
    let out = Command::new(&bin).args(argv).envs(env.iter().map(|(k, v)| (k, v))).stdin(Stdio::null()).output().map_err(|e| anyhow!("could not start {}: {e}", bin.display()))?;
    let (so, se) = (String::from_utf8_lossy(&out.stdout).trim().to_string(), String::from_utf8_lossy(&out.stderr).trim().to_string());
    if !out.status.success() {
        bail!("chitin {} failed ({}): {}", argv.first().map_or("", String::as_str), out.status, if se.is_empty() { if so.is_empty() { "no output".to_string() } else { so } } else { se });
    }
    Ok(so)
}

pub fn queue_intent(home: &str, job: &Job) -> Result<String> {
    run_chitin(home, &queue_argv(job, &recipient()), &queue_env(job))
}

pub fn report(home: &str, job: &Job, run: &Run) -> Result<String> {
    run_chitin(home, &report_argv(job, run, &title()), &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::tests::job;
    use crate::model::Boundary;

    const NASTY: &[&str] = &["plain", "(parenthetical) here", "it's \"quoted\"", "a; b && c | d", "$(whoami) `id` $HOME", "line1\nline2\r\n# from: evil", "emoji 🦉 and ünïcode", "<tag> & {brace} [x] *?", "--flag-looking", "-", ""];

    fn run(ok: bool) -> Run {
        Run { id: "r".into(), job: "0123456789ab".into(), started_at: "a".into(), ended_at: "b".into(), exit: Some(if ok { 0 } else { 2 }), signal: None, spawn_error: None, boundary_used: Boundary::None, env_digest: "e".into(), output_digest: "o".into(), output_bytes: 0, approval: None, summary: "exit 0; 3 lines of output".into() }
    }

    #[test]
    fn titles_with_punctuation_are_data_in_a_single_argv_element_each() {
        for t in NASTY {
            let mut j = job("0123456789ab", "t", None, false);
            j.title = if t.is_empty() { "x".into() } else { t.to_string() };
            let argv = report_argv(&j, &run(true), "praxis");
            assert_eq!(argv.len(), 5, "{t:?}");
            assert_eq!(&argv[..4], ["say", "--as", "praxis", "seat-a"]);
            assert!(argv[4].starts_with("done: "), "{t:?} -> {:?}", argv[4]);
            assert!(!argv[4].contains('\n') && !argv[4].contains('\r'), "one line: {t:?}");
            assert!(argv[4].contains("[job 0123456789ab]") && argv[4].contains("exit 0; 3 lines of output"), "the parts after the title survive: {:?}", argv[4]);
            let q = queue_argv(&j, "praxis");
            assert_eq!(q[..4], ["say", "--queue", "--as", "bobby"]);
            assert_eq!(q[q.len() - 2], "praxis", "positional recipient is praxis's own seat, last two args are recipient + text");
            assert!(q[q.len() - 1].contains("praxis-digest: sha256:"));
        }
    }

    #[test]
    fn a_parenthetical_survives_in_the_report() {
        let mut j = job("0123456789ab", "t", None, false);
        j.title = "exe-host 2/3: paste the Client ID (not a secret)".into();
        assert!(report_text(&j, &run(true)).contains("(not a secret)"));
    }

    #[test]
    fn failures_say_failed_and_long_titles_are_cut_not_dropped() {
        let mut j = job("0123456789ab", "t", None, false);
        j.title = "t".repeat(5000);
        let r = report_text(&j, &run(false));
        assert!(r.starts_with("failed: ") && r.chars().count() <= REPORT_MAX);
    }

    #[test]
    fn queue_carries_effect_and_undo_and_runs_as_the_asker() {
        let j = job("0123456789ab", "t", None, false);
        let q = queue_argv(&j, "praxis");
        let at = |flag: &str| q[q.iter().position(|a| a == flag).unwrap() + 1].clone();
        assert_eq!(at("--ask"), "Run: job 0123456789ab");
        assert!(at("--effect").starts_with("e (runs at boundary none)"));
        assert_eq!((at("--undo"), at("--undo-how")), ("partly".to_string(), "u".to_string()), "chitin takes yes|no|partly; free text is the how");
        let mut scripted = j.clone();
        scripted.manifest.undo_script_sha256 = Some("cc".repeat(32));
        let q = queue_argv(&scripted, "praxis");
        assert_eq!(q[q.iter().position(|a| a == "--undo").unwrap() + 1], "yes");
        assert_eq!(queue_env(&j), vec![("CHITIN_TITLE".to_string(), "seat-a".to_string())]);
    }

    #[test]
    fn the_receipt_gives_the_intent_id_and_its_sign_page() {
        let r = "queued 3de5a1304cc4: waits for bobby's signature (passkey); see: chitin pending --as bobby";
        assert_eq!(queued_id(r).as_deref(), Some("3de5a1304cc4"));
        for bad in ["", "queued ../etc: x", "queued 3DE5A1304CC4: x", "written abc", "queued 3de5a1304cc4zz: x"] {
            assert_eq!(queued_id(bad), None, "{bad:?}");
        }
        assert_eq!(approve_url("3de5a1304cc4"), "https://basis.tail556f5b.ts.net/approve/3de5a1304cc4");
    }

    #[test]
    fn tools_are_found_in_fixed_dirs_not_the_callers_path() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join(".local/bin")).unwrap();
        std::fs::write(d.path().join(".local/bin/chitin"), "#!/bin/sh\n").unwrap();
        let home = d.path().to_str().unwrap();
        assert!(resolve_tool("chitin", home).unwrap().ends_with(".local/bin/chitin"));
        assert!(resolve_tool("definitely-not-a-tool", home).is_none());
    }
}
