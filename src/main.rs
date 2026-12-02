//! praxis: list | show <id> | run <id> | log <id> | queue | sitting | retire | resume | query | sync | import-fleet-run
//! Every command takes --json where it prints data. Nothing here reads the caller's PATH.
use anyhow::{anyhow, bail, Context, Result};
use praxis::fold::{Page, Snapshot};
use praxis::journal::Journal;
use praxis::model::{Boundary, InputKind, InputSpec, Mount, SittingRef};
use praxis::ops::{self, QueueSpec, RunCtx};
use praxis::{chitin, facto, import};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

const USAGE: &str = "usage:
  praxis list [--json]                         what is waiting (and what needs you)
  praxis show <id> [--json]                    the review: script, boundary, effect, undo, state
  praxis run <id> [--input NAME=value]... [--no-report]
  praxis log <id>                              the last run's output
  praxis queue --title T --why W --asker SEAT --kind K --effect E (--undo T | --undo-script FILE)
        [--boundary session|none|sandbox|vm|remote] [--target LIMA_INSTANCE|[USER@]HOST] [--runs-on anywhere|NODE] [--reason R] [--flake REF] [--path DIR]... [--var K=V]...
        [--network] [--mount ro:/p|rw:/p]... [--secret ITEM]... [--input NAME:word|digits|text]...
        [--require-os macos|linux] [--require-arch aarch64|x86_64] [--require-mem-gb N] [--require-gui]
        [--require-capability C]... [--max-cost N] [--data-in BYTES] [--data-out BYTES]
        [--timeout SECS] [--sitting ID --ord N] [--hands TEXT] [--no-chitin] (<script-file> | -)
  praxis runner [--once] [--interval SECS] [--report]   the agent: post sign-me notifications, run signed jobs
  praxis sitting new --title T --asker SEAT
  praxis retire <id> --reason R [--by WHO]
  praxis resume <id>                           Bobby did what a hands step asked
  praxis sync-node <node> [--target HOST] [--no-report]   push jobs placed on <node>, pull its results (ssh out only)
  praxis node-serve                            the forced command on a node (PRAXIS_NODE, PRAXIS_NO_SECRETS)
  praxis node announce --id NAME [--tag T]... [--capability C]... [--gui]   record what this machine is
  praxis node list [--json]
  praxis query <waiting|awaiting-you|sitting-steps|job-runs|recent-done|nodes|job-reports|misfits> [PARAM] [--skip N]
        (PARAM: sitting id, job id, or an ISO time for recent-done and misfits)
  praxis sync [--facto URL]                    project the journal into facto (graph praxis)
  praxis import-fleet-run [DIR]                read fleet-run's pending jobs (again is a no-op per script)
        show, run and log also take the fleet-run name of an imported job
env: PRAXIS_NODE (this machine's node id, recorded on reports), PRAXIS_STATE (default ~/.local/state/praxis), PRAXIS_CHITIN_JOBS (default ~/.local/state/chitin/jobs), FACTO_URL, PRAXIS_CHITIN,
     PRAXIS_CHITIN_TO (approval recipient, default approvals), PRAXIS_CHITIN_TITLE (report sender, default praxis),
     PRAXIS_CHITIN_INBOX (default <chitin state>/inbox/<recipient>.jsonl),
     PRAXIS_APPROVE_BASE (sign page host, default https://basis.tail556f5b.ts.net), PRAXIS_NOTIFIER (default chitin notify, as PRAXIS_CHITIN_TITLE)";

fn opt(a: &mut Vec<String>, name: &str) -> Result<Option<String>> {
    match a.iter().position(|x| x == name) {
        None => Ok(None),
        Some(i) => {
            if i + 1 >= a.len() {
                bail!("{name} needs a value");
            }
            let v = a.remove(i + 1);
            a.remove(i);
            Ok(Some(v))
        }
    }
}
fn opts(a: &mut Vec<String>, name: &str) -> Result<Vec<String>> {
    let mut v = vec![];
    while let Some(x) = opt(a, name)? {
        v.push(x);
    }
    Ok(v)
}
fn flag(a: &mut Vec<String>, name: &str) -> bool {
    match a.iter().position(|x| x == name) {
        Some(i) => {
            a.remove(i);
            true
        }
        None => false,
    }
}

fn home() -> Result<String> {
    std::env::var("HOME").map_err(|_| anyhow!("HOME is not set"))
}
fn state_dir() -> Result<PathBuf> {
    std::env::var("PRAXIS_STATE").map(PathBuf::from).or_else(|_| home().map(|h| PathBuf::from(h).join(".local/state/praxis")))
}
fn journal() -> Result<Journal> {
    Journal::open(state_dir()?)
}
/// The inbox approvals land in: PRAXIS_CHITIN_INBOX, else `<chitin state>/inbox/<recipient>.jsonl`.
fn chitin_inbox(home: &str) -> PathBuf {
    std::env::var("PRAXIS_CHITIN_INBOX").map(PathBuf::from).unwrap_or_else(|_| {
        let st = std::env::var("CHITIN_STATE_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(home).join(".local/state/chitin"));
        st.join("inbox").join(format!("{}.jsonl", chitin::recipient()))
    })
}
/// The doorbell: chitin (`chitin notify`, as praxis's seat) from praxis's fixed tool dirs; PRAXIS_NOTIFIER (absolute)
/// names a chitin binary instead. No ad-hoc macOS banners: Bobby's alerts go through chitin (2026-10-17).
fn notifier(home: &str) -> Option<PathBuf> {
    match std::env::var("PRAXIS_NOTIFIER") {
        Ok(p) if p.starts_with('/') => Some(PathBuf::from(p)),
        _ => chitin::resolve_tool("chitin", home),
    }
}
/// A praxis job id, or a fleet-run name an import recorded (import::resolve). Anything else is passed
/// through unchanged, so a sitting id or an unknown id gets the command's own answer.
fn job_id(j: &Journal, arg: &str) -> Result<String> {
    Ok(import::resolve(&Snapshot::from_events(&j.load()?), arg).unwrap_or_else(|| arg.to_string()))
}
fn caller_env() -> BTreeMap<String, String> {
    std::env::vars().collect()
}
fn ctx(inputs: BTreeMap<String, String>, report: bool) -> Result<RunCtx> {
    let home = home()?;
    // A node with PRAXIS_NO_SECRETS (orthrus, until a per-job service account exists) refuses every secret item.
    let secret_source: Box<dyn praxis::secrets::SecretSource> = if std::env::var("PRAXIS_NO_SECRETS").is_ok() {
        Box::new(praxis::secrets::Refuse("this node has no secret source (PRAXIS_NO_SECRETS); run the job where a per-job 1Password service account exists".into()))
    } else {
        Box::new(praxis::secrets::OpCli { home: home.clone(), vault: std::env::var("PRAXIS_OP_VAULT").unwrap_or_else(|_| "Praxis".into()), caller_env: caller_env() })
    };
    Ok(RunCtx {
        secret_source,
        node_id: std::env::var("PRAXIS_NODE").unwrap_or_else(|_| "unannounced".into()),
        chitin_jobs_dir: std::env::var("PRAXIS_CHITIN_JOBS").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(&home).join(".local/state/chitin/jobs")),
        chitin_inbox: Some(chitin_inbox(&home)),
        home,
        caller_env: caller_env(),
        inputs,
        interpreter: std::env::var("PRAXIS_INTERPRETER").unwrap_or_else(|_| praxis::run::DEFAULT_INTERPRETER.into()),
        report,
    })
}

fn kv(s: &str) -> Result<(String, String)> {
    s.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).ok_or_else(|| anyhow!("expected NAME=value, got {s:?}"))
}

fn print_json<T: serde::Serialize>(v: &T) -> Result<()> {
    println!("{}", serde_json::to_string(v)?);
    Ok(())
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("praxis: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    if a.is_empty() || matches!(a[0].as_str(), "-h" | "help") {
        println!("{USAGE}");
        return Ok(());
    }
    let cmd = a.remove(0);
    let json = flag(&mut a, "--json");
    match cmd.as_str() {
        "list" => {
            let j = journal()?;
            let snap = Snapshot::from_events(&j.load()?);
            let rows = snap.q_waiting(Page::first());
            if json {
                return print_json(&rows);
            }
            if rows.is_empty() {
                println!("Nothing waiting.");
            }
            for r in &rows {
                println!("{}  {}  [{}, {}]  from {}\n    {}", r.id, r.title, r.state.as_str(), r.boundary.as_str(), r.asker, r.link);
            }
            for s in snap.q_awaiting_you(Page::first()) {
                println!("NEEDS YOU  {}  {}", s.job, s.title);
            }
        }
        "show" => {
            let j = journal()?;
            let id = job_id(&j, a.first().ok_or_else(|| anyhow!("show <id>"))?)?;
            let snap = Snapshot::from_events(&j.load()?);
            let Some(job) = snap.job(&id) else {
                println!("{}", ops::describe(&snap, &id));
                if let Some(s) = snap.sitting(&id) {
                    for st in snap.q_sitting_steps(&s.id, Page::first()) {
                        println!("  {}. {} [{}] {}", st.ord, st.title, st.state.as_str(), if st.hands { "(hands)" } else { "" });
                    }
                    return Ok(());
                }
                bail!("nothing to show");
            };
            if json {
                return print_json(&serde_json::json!({ "job": job, "state": snap.state_of(&id), "note": snap.state_note(&id), "digest": job.digest(), "runs": snap.q_job_runs(&id, Page::first()) }));
            }
            let m = &job.manifest;
            println!("{}\n", ops::describe(&snap, &id));
            println!("from:      {}\nwhy:       {}\nkind:      {}\nboundary:  {}{}\nnetwork:   {}\npath:      {}\nsecrets:   {}\ninputs:    {}\neffect:    {}\nundo:      {}\ndigest:    sha256:{}\n",
                job.asker, job.why, job.kind, m.boundary.as_str(), m.reason.as_ref().map(|r| format!("  (why: {r})")).unwrap_or_default(), if m.network { "yes" } else { "no" },
                if m.path.is_empty() { "(the fixed session PATH)".into() } else { m.path.join(":") }, if m.secrets.is_empty() { "none".into() } else { m.secrets.join(", ") },
                if m.inputs.is_empty() { "none".into() } else { m.inputs.iter().map(|i| i.name.clone()).collect::<Vec<_>>().join(", ") }, m.effect, m.undo.as_deref().unwrap_or("(an undo script)"), job.digest());
            if let Some(h) = &job.hands {
                println!("hands step: {h}");
            } else if let Some(sha) = &job.script_sha256 {
                let bytes = j.get_blob(sha)?;
                for (n, l) in String::from_utf8_lossy(&bytes).lines().enumerate() {
                    println!("{:>4}  {l}", n + 1);
                }
            }
        }
        "run" => {
            let id = a.first().ok_or_else(|| anyhow!("run <id>"))?.clone();
            let mut inputs = BTreeMap::new();
            for s in opts(&mut a, "--input")? {
                let (k, v) = kv(&s)?;
                inputs.insert(k, v);
            }
            let report = !flag(&mut a, "--no-report");
            let j = journal()?;
            let id = job_id(&j, &id)?;
            let r = ops::run_job(&j, &id, &ctx(inputs, report)?, &mut |stream, line| if stream == "err" { eprintln!("{line}") } else { println!("{line}") })?;
            eprintln!("== {}", r.run.summary);
            match &r.report {
                Ok(_) => eprintln!("reported to the asker over chitin"),
                Err(e) => eprintln!("could not report over chitin ({e}); tell the asker: {}", chitin::report_text(Snapshot::from_events(&j.load()?).job(&id).expect("just ran"), &r.run)),
            }
            if !r.run.succeeded() {
                std::process::exit(r.run.exit.filter(|c| *c != 0).unwrap_or(1));
            }
        }
        "log" => {
            let j = journal()?;
            let id = job_id(&j, a.first().ok_or_else(|| anyhow!("log <id>"))?)?;
            let snap = Snapshot::from_events(&j.load()?);
            let runs = snap.q_job_runs(&id, Page::first());
            let r = runs.last().ok_or_else(|| anyhow!("{}", ops::describe(&snap, &id)))?;
            println!("== run {}  {} -> {}  {}", r.id, r.started_at, r.ended_at, r.summary);
            if r.output_bytes > 0 {
                for l in String::from_utf8_lossy(&j.get_blob(&r.output_digest)?).lines() {
                    let v: serde_json::Value = serde_json::from_str(l)?;
                    println!("{}  {}", if v["stream"] == "err" { "E" } else { "O" }, v["line"].as_str().unwrap_or(""));
                }
            }
        }
        "runner" => {
            // The launchd agent: post pending sign-me notices, then run every job whose signed approval has arrived.
            // No window, no terminal, nothing typed. The interval is a local file check, not a network poll.
            let once = flag(&mut a, "--once");
            // Off by default: a report is a say from praxis's own seat, which home does not declare yet.
            let report = flag(&mut a, "--report");
            let interval = opt(&mut a, "--interval")?.map(|s| s.parse::<u64>()).transpose()?.unwrap_or(5).max(1);
            let home = home()?;
            let notices = praxis::notice::dir(&state_dir()?);
            let mut warned = false;
            loop {
                match notifier(&home) {
                    Some(n) => {
                        for (job, r) in praxis::notice::show_all(&notices, &n) {
                            match r {
                                Ok(()) => eprintln!("runner: notified Bobby to sign job {job}"),
                                Err(e) => eprintln!("runner: could not notify for job {job}: {e:#}"),
                            }
                        }
                    }
                    None if !warned => {
                        eprintln!("runner: no notifier (chitin not found; set PRAXIS_NOTIFIER); jobs still run once signed");
                        warned = true;
                    }
                    None => {}
                }
                let j = journal()?;
                for (id, r) in ops::drain(&j, &ctx(BTreeMap::new(), report)?, &mut |stream, line| eprintln!("job: {stream}: {line}"))? {
                    match r {
                        Ok(r) => eprintln!("runner: job {id}: {}{}", r.run.summary, r.report.err().map(|e| format!(" (report not sent: {e})")).unwrap_or_default()),
                        Err(e) => eprintln!("runner: job {id} refused: {e:#}"),
                    }
                }
                if once {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_secs(interval));
            }
        }
        "queue" => {
            let mut s = QueueSpec::default();
            let need = |v: Option<String>, n: &str| v.ok_or_else(|| anyhow!("--{n} is required"));
            s.title = need(opt(&mut a, "--title")?, "title")?;
            s.why = need(opt(&mut a, "--why")?, "why")?;
            s.asker = need(opt(&mut a, "--asker")?, "asker")?;
            s.kind = need(opt(&mut a, "--kind")?, "kind")?;
            s.effect = need(opt(&mut a, "--effect")?, "effect")?;
            s.undo = opt(&mut a, "--undo")?;
            if let Some(f) = opt(&mut a, "--undo-script")? {
                s.undo_script = Some(std::fs::read(&f).with_context(|| format!("read {f}"))?);
            }
            s.boundary = opt(&mut a, "--boundary")?.map(|b| Boundary::parse(&b).ok_or_else(|| anyhow!("unknown boundary {b}"))).transpose()?;
            s.reason = opt(&mut a, "--reason")?;
            s.target = opt(&mut a, "--target")?;
            s.runs_on = opt(&mut a, "--runs-on")?;
            let req = praxis::model::Requires {
                os: opt(&mut a, "--require-os")?,
                arch: opt(&mut a, "--require-arch")?,
                min_mem_gb: opt(&mut a, "--require-mem-gb")?.map(|v| v.parse::<u32>()).transpose()?,
                gui_session: flag(&mut a, "--require-gui"),
                capabilities: opts(&mut a, "--require-capability")?,
                max_cost: opt(&mut a, "--max-cost")?.map(|v| v.parse::<u32>()).transpose()?.unwrap_or(0),
            };
            if req != praxis::model::Requires::default() {
                s.requires = Some(req);
            }
            let (data_in, data_out) = (opt(&mut a, "--data-in")?.map(|v| v.parse::<u64>()).transpose()?, opt(&mut a, "--data-out")?.map(|v| v.parse::<u64>()).transpose()?);
            if data_in.is_some() || data_out.is_some() {
                s.data = Some(praxis::model::DataEstimate { inputs_bytes: data_in, outputs_bytes: data_out });
            }
            s.flake = opt(&mut a, "--flake")?;
            s.path = opts(&mut a, "--path")?;
            for v in opts(&mut a, "--var")? {
                let (k, v) = kv(&v)?;
                s.vars.insert(k, v);
            }
            s.network = flag(&mut a, "--network");
            for m in opts(&mut a, "--mount")? {
                let (mode, p) = m.split_once(':').ok_or_else(|| anyhow!("--mount ro:/path or rw:/path"))?;
                s.mounts.push(Mount { path: p.to_string(), rw: match mode { "rw" => true, "ro" => false, _ => bail!("--mount ro:/path or rw:/path") } });
            }
            s.secrets = opts(&mut a, "--secret")?;
            for i in opts(&mut a, "--input")? {
                let (name, kind) = i.split_once(':').ok_or_else(|| anyhow!("--input NAME:word|digits|text"))?;
                s.inputs.push(InputSpec { name: name.into(), kind: match kind { "word" => InputKind::Word, "digits" => InputKind::Digits, "text" => InputKind::Text, _ => bail!("--input kind is word|digits|text") } });
            }
            s.timeout_secs = opt(&mut a, "--timeout")?.map(|t| t.parse::<u64>()).transpose()?;
            let sitting = opt(&mut a, "--sitting")?;
            let ord = opt(&mut a, "--ord")?;
            s.sitting = match (sitting, ord) {
                (Some(id), Some(o)) => Some(SittingRef { id, ord: o.parse()? }),
                (None, None) => None,
                _ => bail!("--sitting and --ord go together"),
            };
            s.hands = opt(&mut a, "--hands")?;
            let no_chitin = flag(&mut a, "--no-chitin");
            match (s.hands.is_some(), a.as_slice()) {
                (true, []) => {}
                (false, [f]) if f == "-" => {
                    let mut b = vec![];
                    std::io::stdin().read_to_end(&mut b)?;
                    s.script = Some(b);
                }
                (false, [f]) => s.script = Some(std::fs::read(f).with_context(|| format!("read {f}"))?),
                _ => bail!("give the script file (or - for stdin), or --hands TEXT with no script"),
            }
            let j = journal()?;
            let job = ops::queue(&j, s)?;
            // The job is journaled first; asking chitin for Bobby's signature may fail without losing it.
            let signing = if no_chitin { "not asked for a signature (--no-chitin)".to_string() } else {
                match chitin::queue_intent(&home()?, &job) {
                    Ok(o) => match chitin::queued_id(&o) {
                        // The runner posts the notification; a sandboxed agent calling queue may not reach the desktop.
                        Some(intent) => {
                            let url = chitin::approve_url(&intent);
                            let n = praxis::notice::Notice { job: job.id.clone(), title: job.title.clone(), asker: job.asker.clone(), url: url.clone() };
                            match praxis::notice::enqueue(&praxis::notice::dir(&state_dir()?), &n) {
                                Ok(()) => format!("signature requested over chitin ({o}); sign page {url}; the runner posts the notification"),
                                Err(e) => format!("signature requested over chitin ({o}); sign page {url}; no notification ({e})"),
                            }
                        }
                        None => format!("signature requested over chitin ({o}); no intent id in the receipt, so no notification"),
                    },
                    Err(e) => format!("queued, but chitin did not take the signature request: {e}"),
                }
            };
            if json {
                return print_json(&serde_json::json!({ "id": job.id, "link": praxis::fold::job_link(&job.id), "digest": job.digest(), "signing": signing }));
            }
            println!("queued {}  {}\n{signing}", job.id, praxis::fold::job_link(&job.id));
        }
        "node" => {
            match a.first().map(String::as_str) {
                Some("announce") => {
                    a.remove(0);
                    let id = opt(&mut a, "--id")?.ok_or_else(|| anyhow!("node announce --id NAME [--tag T]... [--capability C]... [--gui]"))?;
                    let tags = opts(&mut a, "--tag")?;
                    let caps = opts(&mut a, "--capability")?;
                    let gui = flag(&mut a, "--gui");
                    let n = ops::announce_node(&journal()?, &id, tags, caps, gui)?;
                    if json {
                        return print_json(&n);
                    }
                    println!("node {}: {} {} {}, {} GB, gui={}, tags {:?}, capabilities {:?}", n.id, n.os, n.os_version, n.arch, n.mem_gb, n.has_gui_session, n.tags, n.capabilities);
                }
                Some("list") => {
                    let snap = Snapshot::from_events(&journal()?.load()?);
                    let nodes = snap.q_nodes(Page::first());
                    if json {
                        return print_json(&nodes);
                    }
                    for n in nodes {
                        println!("{}  {} {} {}  {} GB  seen {}{}", n.id, n.os, n.os_version, n.arch, n.mem_gb, n.last_seen, if n.online { "" } else { "  OFFLINE" });
                    }
                }
                _ => bail!("node announce|list"),
            }
        }
        "node-serve" => {
            // The forced command on a node: `command="praxis node-serve",restrict` in authorized_keys.
            let node = std::env::var("PRAXIS_NODE").map_err(|_| anyhow!("PRAXIS_NODE must name this node"))?;
            let cfg = praxis::nodesync::ServeCfg { node, allow_secrets: std::env::var("PRAXIS_NO_SECRETS").is_err() };
            let (stdin, stdout) = (std::io::stdin(), std::io::stdout());
            praxis::nodesync::serve(&journal()?, &cfg, &mut stdin.lock(), &mut stdout.lock())?;
        }
        "sync-node" => {
            let target = opt(&mut a, "--target")?;
            let no_report = flag(&mut a, "--no-report");
            let node = a.first().ok_or_else(|| anyhow!("sync-node <node> [--target HOST] [--no-report]"))?.clone();
            let home = home()?;
            let ssh = chitin::resolve_tool("ssh", &home).ok_or_else(|| anyhow!("ssh was not found in the fixed tool dirs (set PRAXIS_SSH)"))?;
            let caller = caller_env();
            let mut env = BTreeMap::new();
            for k in ["HOME", "USER", "LOGNAME", "SSH_AUTH_SOCK"] {
                if let Some(v) = caller.get(k) {
                    env.insert(k.to_string(), v.clone());
                }
            }
            env.insert("PATH".into(), praxis::env::session_path(&home));
            let t = praxis::nodesync::SshTransport { program: ssh, target: target.unwrap_or_else(|| node.clone()), env };
            let j = journal()?;
            let rep = praxis::nodesync::sync_node(&j, &node, &t)?;
            let snap = Snapshot::from_events(&j.load()?);
            for run in rep.pulled.finished_runs() {
                let key = format!("report-{}", run.id);
                if no_report || j.is_consumed(&key) {
                    continue;
                }
                if let Some(job) = snap.job(&run.job) {
                    match chitin::report(&home, job, run) {
                        Ok(_) => {
                            j.consume(&key)?;
                        }
                        Err(e) => eprintln!("could not report run {} to {} over chitin ({e}); it will be retried next pass", run.id, job.asker),
                    }
                }
            }
            if json {
                return print_json(&serde_json::json!({ "pushed_events": rep.pushed_events, "push_accepted": rep.push_accepted, "push_rejected": rep.push_rejected, "pulled": rep.pulled.added.len(), "pull_duplicate": rep.pulled.duplicate, "pull_rejected": rep.pulled.rejected }));
            }
            println!("{node}: pushed {} events ({} accepted, {} rejected); pulled {} new ({} already had, {} rejected)", rep.pushed_events, rep.push_accepted, rep.push_rejected.len(), rep.pulled.added.len(), rep.pulled.duplicate, rep.pulled.rejected.len());
            for r in rep.push_rejected.iter().chain(rep.pulled.rejected.iter()) {
                eprintln!("  rejected: {r}");
            }
        }
        "sitting" => {
            if a.first().map(String::as_str) != Some("new") {
                bail!("sitting new --title T --asker SEAT");
            }
            let title = opt(&mut a, "--title")?.ok_or_else(|| anyhow!("--title"))?;
            let asker = opt(&mut a, "--asker")?.ok_or_else(|| anyhow!("--asker"))?;
            let s = ops::new_sitting(&journal()?, &title, &asker)?;
            println!("{}", s.id);
        }
        "retire" => {
            let reason = opt(&mut a, "--reason")?.ok_or_else(|| anyhow!("--reason is required"))?;
            let by = opt(&mut a, "--by")?.unwrap_or_else(|| std::env::var("CHITIN_TITLE").unwrap_or_else(|_| "bobby".into()));
            let id = a.first().ok_or_else(|| anyhow!("retire <id> --reason R"))?;
            ops::retire(&journal()?, id, &by, &reason)?;
            println!("retired {id}");
        }
        "resume" => {
            let id = a.first().ok_or_else(|| anyhow!("resume <id>"))?;
            ops::resume(&journal()?, id, &ctx(BTreeMap::new(), false)?)?;
            println!("resumed {id}");
        }
        "query" => {
            let name = a.first().ok_or_else(|| anyhow!("query <name>"))?.clone();
            let skip = opt(&mut a, "--skip")?.map(|s| s.parse::<usize>()).transpose()?.unwrap_or(0);
            let param = a.get(1).cloned();
            let page = Page { skip, limit: 100 };
            let snap = Snapshot::from_events(&journal()?.load()?);
            let need = || param.clone().ok_or_else(|| anyhow!("{name} needs a parameter"));
            match name.as_str() {
                "waiting" => print_json(&snap.q_waiting(page))?,
                "awaiting-you" => print_json(&snap.q_awaiting_you(page))?,
                "sitting-steps" => print_json(&snap.q_sitting_steps(&need()?, page))?,
                "job-runs" => print_json(&snap.q_job_runs(&need()?, page))?,
                "recent-done" => print_json(&snap.q_recent_done(&need()?, page))?,
                "nodes" => print_json(&snap.q_nodes(page))?,
                "job-reports" => print_json(&snap.q_job_reports(&need()?, page))?,
                "misfits" => print_json(&snap.q_misfits(&need()?, page))?,
                _ => bail!("unknown query {name}"),
            }
        }
        "sync" => {
            let url = opt(&mut a, "--facto")?.or_else(|| std::env::var("FACTO_URL").ok()).unwrap_or_else(|| facto::DEFAULT_URL.into());
            let j = journal()?;
            let ev = j.load()?;
            let (v, e) = facto::sync(&url, &ev)?;
            println!("graph {}: {v} vertices, {e} edges at {url}", facto::GRAPH);
        }
        "import-fleet-run" => {
            let dir = a.first().map(PathBuf::from).unwrap_or_else(|| PathBuf::from(home().unwrap_or_default()).join(".local/state/fleet-run/pending"));
            let (jobs, skipped) = import::import_dir(&journal()?, &dir)?;
            for j in &jobs {
                println!("imported {}  {}  (asker {})", j.id, j.title, j.asker);
            }
            for s in skipped {
                println!("skipped {s}");
            }
            println!("{} imported. They are unclassified (boundary session) and need a signature before they run.", jobs.len());
        }
        other => bail!("unknown command {other}\n{USAGE}"),
    }
    Ok(())
}
