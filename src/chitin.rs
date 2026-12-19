//! Talking to chitin: queue an intent for Bobby's Touch ID, and report a result to the asker.
//! Arguments are built as argv vectors from fields. No shell string and no header parsing exist anywhere
//! on this path, so a parenthesis, quote or newline in a title is just data (the 2026-11-07 failure:
//! a parenthetical in the `# from:` header broke the report).
use crate::approval::{batch_text, intent_text_for, Batch};
use crate::env::tool_dirs;
use crate::model::{Job, Mode, Run};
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

/// `chitin say --queue --as bobby <asker> <text> --ask .. --why .. --effect .. --undo yes|partly --undo-how ..`
/// The queuer's identity is CHITIN_TITLE, set by the caller (see `queue_env`).
/// `mode` is what the signature will cover: Bobby reads "Run:" or "Dry run:" and the signed text says the same.
pub fn queue_argv(job: &Job, mode: Mode) -> Vec<String> {
    let (can, how) = undo(job);
    say_queue(&format!("{}: {}", if mode == Mode::Dry { "Dry run" } else { "Run" }, job.title), &job.why, &effect(job), can, &how, &job.asker, intent_text_for(job, mode))
}

/// The same request for a batch: one intent, one signature, every safe job in it. The ask, why, effect and undo
/// name each job; the text lists each with its digest, and what was left out (`approval::batch_text`).
pub fn queue_batch_argv(b: &Batch) -> Vec<String> {
    fn each(b: &Batch, f: impl Fn(&Job) -> String) -> String {
        b.jobs.iter().map(f).collect::<Vec<_>>().join("; ")
    }
    let ask = format!("Run {} jobs: {}", b.jobs.len(), each(b, |j| j.title.clone()));
    // "yes" only when every job in it has an undo script; one with manual undo text makes the whole batch "partly".
    let can = if b.jobs.iter().all(|j| undo(j).0 == "yes") { "yes" } else { "partly" };
    say_queue(&ask, &each(b, |j| format!("{}: {}", j.title, j.why)), &each(b, |j| format!("{}: {}", j.title, effect(j))), can, &each(b, |j| format!("{}: {}", j.title, undo(j).1)), &b.asker, batch_text(b))
}

fn effect(job: &Job) -> String {
    format!("{} (runs at boundary {})", job.manifest.effect, job.manifest.boundary.as_str())
}

/// chitin's signing request takes undo as `yes|no|partly` (`--undo`) and how (`--undo-how`); it refuses free text in
/// `--undo`. Praxis can itself undo only what an undo script does, so a job with one is "yes"; a job with manual undo
/// text only is "partly", and the text says how. The request never claims more than Praxis can do. (A job declares one
/// or the other: `Manifest::validate`.)
fn undo(job: &Job) -> (&'static str, String) {
    let text = job.manifest.undo.clone().filter(|u| !u.trim().is_empty());
    if job.manifest.undo_script_sha256.is_some() {
        ("yes", text.unwrap_or_else(|| "run the undo script in the review".into()))
    } else {
        ("partly", text.unwrap_or_else(|| "no undo was declared".into()))
    }
}

fn say_queue(ask: &str, why: &str, effect: &str, undo_can: &str, undo_how: &str, to: &str, text: String) -> Vec<String> {
    let mut a: Vec<String> = ["say", "--queue", "--as", "bobby"].iter().map(|s| s.to_string()).collect();
    a.extend(["--ask".into(), flat(ask, 200)]);
    a.extend(["--why".into(), flat(why, 400)]);
    a.extend(["--effect".into(), flat(effect, 400)]);
    a.extend(["--undo".into(), undo_can.to_string()]);
    a.extend(["--undo-how".into(), flat(undo_how, 400)]);
    a.push(to.to_string());
    a.push(text);
    a
}

pub fn queue_env(job: &Job) -> Vec<(String, String)> {
    asker_env(&job.asker)
}

fn asker_env(asker: &str) -> Vec<(String, String)> {
    vec![("CHITIN_TITLE".into(), asker.to_string())]
}

/// The report back to the asker, built from fields.
pub fn report_text(job: &Job, run: &Run) -> String {
    let verdict = if run.succeeded() { "done" } else { "failed" };
    flat(&format!("{verdict}: {} [job {}] {}", job.title, job.id, run.summary), REPORT_MAX)
}

/// The seat praxis reports runs from: its own, `praxis` (Bobby signed it 2026-12-11, chitin 2ae4ff7141b2; home declares it on
/// phobos with exactly personal-desktop as its edge). A report is never sent as bobby: a bot does not speak as him. None would
/// keep the result in the journal only.
pub const REPORT_SEAT: Option<&str> = Some("praxis");

/// `chitin say --as <seat> <asker> <text>`
pub fn report_argv(seat: &str, job: &Job, run: &Run) -> Vec<String> {
    vec!["say".into(), "--as".into(), seat.into(), job.asker.clone(), report_text(job, run)]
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

/// One half of a node sync pass as a say to the node's runner seat: the text is exactly what `praxis node-serve` reads, and the
/// meta names the half, the node and the sha256 of the text, so the runner can refuse a text that changed on the way.
/// `chitin say --as <seat> --meta op=<half> --meta node=<node> --meta digest=sha256:<hex> <runner> <text>`
pub fn node_say_argv(seat: &str, runner: &str, node: &str, half: &str, body: &[u8]) -> Result<Vec<String>> {
    let text = std::str::from_utf8(body).map_err(|_| anyhow!("the {half} request for {node} is not text; chitin carries text only"))?;
    let meta = [format!("op={half}"), format!("node={node}"), format!("digest=sha256:{}", crate::digest::sha256_hex(body))];
    let mut v: Vec<String> = vec!["say".into(), "--as".into(), seat.into()];
    for m in meta {
        v.push("--meta".into());
        v.push(m);
    }
    v.push(runner.into());
    v.push(text.into());
    Ok(v)
}

/// The blob a runner named when it acked a say done, from the state lines of `chitin msg <id> --json`. A declined say is an
/// error carrying the runner's reason; a say not yet done is an error too, so nothing is ever taken from half an answer.
pub fn done_ref(states: &str) -> Result<String> {
    let mut found = None;
    for line in states.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| anyhow!("unreadable state line from chitin: {e}"))?;
        match v["state"].as_str() {
            Some("declined") => bail!("the runner declined: {}", v["why"].as_str().unwrap_or("no reason given")),
            Some("done") => found = Some(v["ref"].as_str().or(v["artifact"].as_str()).map(str::to_string)),
            _ => {}
        }
    }
    match found {
        Some(Some(r)) => Ok(r),
        Some(None) => bail!("the runner acked done without naming a blob"),
        None => bail!("the runner has not acked done yet"),
    }
}

pub fn say_node(home: &str, seat: &str, runner: &str, node: &str, half: &str, body: &[u8]) -> Result<String> {
    run_chitin(home, &node_say_argv(seat, runner, node, half, body)?, &[])
}

/// What `node-serve` wrote for the say `msg_id`: the blob its runner's done ack names.
pub fn node_answer(home: &str, msg_id: &str) -> Result<Vec<u8>> {
    let r = done_ref(&run_chitin(home, &["msg".into(), msg_id.into(), "--json".into()], &[])?)?;
    Ok(run_chitin(home, &["blob".into(), "show".into(), r], &[])?.into_bytes())
}

/// Queue the job's sign for Bobby; Ok is the waiting intent's id, and only that (`queued_intent`).
pub fn queue_intent(home: &str, job: &Job, mode: Mode) -> Result<String> {
    queued_intent(&run_chitin(home, &queue_argv(job, mode), &queue_env(job))?)
}

pub fn queue_batch_intent(home: &str, b: &Batch) -> Result<String> {
    queued_intent(&run_chitin(home, &queue_batch_argv(b), &asker_env(&b.asker))?)
}

/// The id of the intent chitin queued for Bobby's signature, from `chitin say --queue`'s output
/// (`queued <12 hex>: waits for bobby's signature ...`). Anything else is an error, never a success: chitin also prints
/// `queued <msg_id>` when it spools a plain say, and a plain say is not a sign request (PRAXIS-GAPS 2, 2026-12-19).
pub fn queued_intent(out: &str) -> Result<String> {
    out.lines()
        .find_map(|l| {
            let (id, rest) = l.strip_prefix("queued ")?.split_once(": ")?;
            let hex = id.len() == 12 && id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            (hex && rest.starts_with("waits for bobby's signature")).then(|| id.to_string())
        })
        .ok_or_else(|| anyhow!("chitin queued no waiting intent for bobby (it said: {})", if out.is_empty() { "nothing" } else { out }))
}

/// The seat that asks: the flag, else CHITIN_TITLE. There is no default. Falling back to "bobby" made chitin refuse the
/// queue (bobby signs through an external signer, so a queue as him has no verified origin) after the job was already
/// journaled (PRAXIS-GAPS 3 and 4, 2026-12-19), so an unnamed asker refuses before anything is written.
pub fn resolve_seat(flag: Option<String>, env_title: Option<String>, flag_name: &str) -> Result<String> {
    let named = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    let seat = named(flag).or_else(|| named(env_title)).ok_or_else(|| anyhow!("no asking seat: pass {flag_name} SEAT or set CHITIN_TITLE to the seat that asks (praxis never falls back to bobby, who signs)"))?;
    acting_seat(&seat, flag_name)
}

/// Every name a caller supplies for who asks or acts (--asker, --by, --as, CHITIN_TITLE, a script's `# from:`) passes
/// here. "bobby" never does: that name signs, by passkey, and nothing a seat types can stand for it. An agent seat that
/// passed --by bobby retired 24 jobs under his name on 2026-12-19; the record could not tell them from his.
pub fn acting_seat(name: &str, what: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() {
        bail!("{what} is empty: name the seat that asks or acts");
    }
    if n == crate::approval::APPROVER {
        bail!("refused: {what} {n}: bobby is the signer, never a seat that asks or acts; name the seat that does (its CHITIN_TITLE)");
    }
    Ok(n.to_string())
}

pub fn report(home: &str, job: &Job, run: &Run) -> Result<String> {
    let seat = REPORT_SEAT.ok_or_else(|| anyhow!("praxis has no chitin seat of its own yet and never reports as bobby; the result is in the journal (praxis show {})", job.id))?;
    run_chitin(home, &report_argv(seat, job, run), &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::tests::job;
    use crate::model::Boundary;

    const NASTY: &[&str] = &["plain", "(parenthetical) here", "it's \"quoted\"", "a; b && c | d", "$(whoami) `id` $HOME", "line1\nline2\r\n# from: evil", "emoji 🦉 and ünïcode", "<tag> & {brace} [x] *?", "--flag-looking", "-", ""];

    fn run(ok: bool) -> Run {
        Run { id: "r".into(), job: "0123456789ab".into(), name: String::new(), started_at: "a".into(), ended_at: "b".into(), exit: Some(if ok { 0 } else { 2 }), signal: None, spawn_error: None, boundary_used: Boundary::None, env_digest: "e".into(), output_digest: "o".into(), output_bytes: 0, approval: None, summary: "exit 0; 3 lines of output".into(), dry: false, started_by: None }
    }

    #[test]
    fn only_a_waiting_intent_for_bobby_counts_as_queued() {
        let ok = "queued 0123456789ab: waits for bobby's signature (Touch ID); see: chitin pending --as bobby";
        assert_eq!(queued_intent(ok).unwrap(), "0123456789ab");
        for bad in ["queued 0123456789ab", "queued msg-abc: spooled", "written 0123456789ab", "queued 0123456789AB: waits for bobby's signature", "queued 0123456789ab: waits for seat-a's signature", ""] {
            assert!(queued_intent(bad).is_err(), "{bad:?} is not a waiting intent");
        }
    }

    #[test]
    fn an_asker_is_named_or_refused_never_bobby_by_default() {
        assert_eq!(resolve_seat(Some("seat-a".into()), Some("seat-b".into()), "--asker").unwrap(), "seat-a");
        assert_eq!(resolve_seat(None, Some("seat-b".into()), "--asker").unwrap(), "seat-b");
        for env in [None, Some(String::new()), Some("  ".into())] {
            let e = resolve_seat(None, env, "--asker").unwrap_err().to_string();
            assert!(e.contains("--asker SEAT") && e.contains("never falls back to bobby"), "{e}");
        }
    }

    #[test]
    fn a_report_is_never_sent_as_bobby() {
        // With no seat of its own, report() refuses before it looks for chitin at all: nothing is run, nothing is sent as bobby.
        assert!(REPORT_SEAT.map_or(true, |s| s != "bobby"), "the report seat is never bobby");
        if let Some(seat) = REPORT_SEAT {
            let argv = report_argv(seat, &job("0123456789ab", "t", None, false), &run(true));
            assert_eq!(&argv[..4], ["say", "--as", "praxis", "seat-a"], "a report goes out as praxis's own seat, to the asker");
        }
        if REPORT_SEAT.is_none() {
            let j = job("0123456789ab", "t", None, false);
            let e = report("/nonexistent-praxis-home", &j, &run(true)).unwrap_err().to_string();
            assert!(e.contains("never reports as bobby") && e.contains("praxis show 0123456789ab"), "{e}");
        }
    }

    #[test]
    fn titles_with_punctuation_are_data_in_a_single_argv_element_each() {
        for t in NASTY {
            let mut j = job("0123456789ab", "t", None, false);
            j.title = if t.is_empty() { "x".into() } else { t.to_string() };
            let argv = report_argv("praxis", &j, &run(true));
            assert_eq!(argv.len(), 5, "{t:?}");
            assert_eq!(&argv[..4], ["say", "--as", "praxis", "seat-a"]);
            assert!(argv[4].starts_with("done: "), "{t:?} -> {:?}", argv[4]);
            assert!(!argv[4].contains('\n') && !argv[4].contains('\r'), "one line: {t:?}");
            assert!(argv[4].contains("[job 0123456789ab]") && argv[4].contains("exit 0; 3 lines of output"), "the parts after the title survive: {:?}", argv[4]);
            let q = queue_argv(&j, Mode::Apply);
            assert_eq!(q[..4], ["say", "--queue", "--as", "bobby"]);
            assert_eq!(q[q.len() - 2], "seat-a", "positional recipient is the asker, last two args are recipient + text");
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
        let q = queue_argv(&j, Mode::Apply);
        let at = |flag: &str| q[q.iter().position(|a| a == flag).unwrap() + 1].clone();
        assert_eq!(at("--ask"), "Run: job 0123456789ab");
        assert!(q.last().unwrap().contains("praxis-mode: apply"));
        let d = queue_argv(&j, Mode::Dry);
        assert_eq!(d[d.iter().position(|a| a == "--ask").unwrap() + 1], "Dry run: job 0123456789ab");
        assert!(d.last().unwrap().contains("praxis-mode: dry"));
        assert!(at("--effect").starts_with("e (runs at boundary none)"));
        assert_eq!(at("--undo"), "partly", "manual undo text only: Praxis cannot undo it itself");
        assert_eq!(at("--undo-how"), "u");
        assert_eq!(queue_env(&j), vec![("CHITIN_TITLE".to_string(), "seat-a".to_string())]);
    }

    #[test]
    fn undo_is_what_chitin_takes_yes_only_with_an_undo_script() {
        // chitin refuses anything but yes|no|partly in --undo ("a signing request needs undo (yes|no|partly)").
        let mut j = job("0123456789ab", "t", None, false);
        j.manifest.undo_script_sha256 = Some("ab".repeat(32));
        let q = queue_argv(&j, Mode::Apply);
        let at = |flag: &str| q[q.iter().position(|a| a == flag).unwrap() + 1].clone();
        assert_eq!((at("--undo").as_str(), at("--undo-how").as_str()), ("yes", "u"));
        j.manifest.undo = None;
        let q = queue_argv(&j, Mode::Apply);
        assert_eq!(q[q.iter().position(|a| a == "--undo-how").unwrap() + 1], "run the undo script in the review");
        for q in [queue_argv(&j, Mode::Dry), queue_argv(&job("0123456789ab", "t", None, false), Mode::Apply)] {
            let can = &q[q.iter().position(|a| a == "--undo").unwrap() + 1];
            assert!(["yes", "no", "partly"].contains(&can.as_str()), "{can}");
        }
    }

    #[test]
    fn a_batch_is_one_request_from_its_asker_naming_each_job() {
        // Only jobs the sandbox bounds are batched (widening::widenings).
        let sandboxed = |id: &str| {
            let mut j = job(id, "t", None, false);
            j.manifest.boundary = Boundary::Sandbox;
            j
        };
        let batch = Batch::of(&[sandboxed("0123456789ab"), sandboxed("ba9876543210")]).unwrap();
        let q = queue_batch_argv(&batch);
        let at = |flag: &str| q[q.iter().position(|a| a == flag).unwrap() + 1].clone();
        assert_eq!(q[..4], ["say", "--queue", "--as", "bobby"]);
        assert_eq!(at("--ask"), "Run 2 jobs: job 0123456789ab; job ba9876543210");
        assert!(at("--effect").starts_with("job 0123456789ab: e (runs at boundary sandbox); job ba9876543210: e"));
        assert_eq!(at("--undo"), "partly", "no job in it has an undo script");
        assert_eq!(at("--undo-how"), "job 0123456789ab: u; job ba9876543210: u");
        assert_eq!((q[q.len() - 2].as_str(), q[q.len() - 1].clone()), ("seat-a", batch_text(&batch)));
        assert_eq!(asker_env(&batch.asker), vec![("CHITIN_TITLE".to_string(), "seat-a".to_string())]);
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

    #[test]
    fn a_node_say_carries_the_request_as_its_text_and_names_its_digest() {
        let body = b"{\"op\":\"pull\",\"from\":3}\n";
        let v = node_say_argv("praxis", "work-orthrus-runner", "orthrus", "pull", body).unwrap();
        assert_eq!(&v[..3], ["say", "--as", "praxis"]);
        let digest = format!("digest=sha256:{}", crate::digest::sha256_hex(body));
        assert_eq!(v[3..9], ["--meta", "op=pull", "--meta", "node=orthrus", "--meta", digest.as_str()]);
        assert_eq!(v[9], "work-orthrus-runner");
        assert_eq!(v[10].as_bytes(), body, "the text is the request, byte for byte");
        assert_eq!(v.len(), 11);
        assert!(node_say_argv("praxis", "r", "orthrus", "push", &[0xff, 0xfe]).is_err(), "chitin carries text only");
    }

    #[test]
    fn an_answer_is_taken_only_from_a_done_ack_that_names_a_blob() {
        let read = r#"{"ts":"t","state":"read","signer":"work-orthrus-runner"}"#;
        let acting = r#"{"ts":"t","state":"acting","signer":"work-orthrus-runner"}"#;
        let done = r#"{"ts":"t","state":"done","signer":"work-orthrus-runner","ref":"sha256:ab"}"#;
        assert_eq!(done_ref(&format!("{read}\n{acting}\n{done}\n")).unwrap(), "sha256:ab");
        assert_eq!(done_ref(r#"{"state":"done","artifact":"sha256:cd"}"#).unwrap(), "sha256:cd");
        assert!(done_ref(&format!("{read}\n{acting}\n")).unwrap_err().to_string().contains("not acked done"));
        assert!(done_ref("").unwrap_err().to_string().contains("not acked done"));
        assert!(done_ref(r#"{"state":"done"}"#).unwrap_err().to_string().contains("without naming a blob"));
        let declined = r#"{"state":"declined","why":"kind nix-build is not declared here"}"#;
        assert!(done_ref(&format!("{read}\n{declined}\n")).unwrap_err().to_string().contains("kind nix-build is not declared here"));
        assert!(done_ref("not json").is_err());
    }
}
