//! The one-time read of fleet-run's pending jobs (`~/.local/state/fleet-run/pending/*.sh`).
//! The `# title:`, `# from:` and `# runs-on:` headers and an `Undo:` comment are read tolerantly, once, into
//! the job's title, asker, placement and undo, which the signature then covers; nothing about a job is
//! derived from parsing them later. Two manifest headers may narrow or describe an import, never widen it:
//! `# praxis-network: no` turns network off (any other value, or none, leaves it on), and `# praxis-dry-mode: yes`
//! says the script honours PRAXIS_MODE=dry. Both land in the manifest, so in the digest the signer sees.
//!
//! The same import over fleet-decisions (`--declared`, item 18): a script becomes a job only under the name its
//! `# job:` line declares, and after that job's first real successful run the script is moved into `retired/`
//! beside it (`retire_scripts`), the fleet's convention. Never deleted.
use crate::clock;
use crate::digest::sha256_hex;
use crate::fold::Snapshot;
use crate::journal::{Event, Journal};
use crate::model::{Boundary, Job, RunState, ScriptImport, ScriptRetirement, State};
use crate::ops::{self, QueueSpec};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub const FALLBACK_ASKER: &str = "claude-break-glass";

fn header<'a>(script: &'a str, key: &str) -> Option<&'a str> {
    script.lines().take(12).find_map(|l| l.strip_prefix(&format!("# {key}: ")))
}

/// A seat name from the front of a `# from:` value, which may carry free text like "(from x)".
pub fn asker_of(from: Option<&str>) -> String {
    let word: String = from.unwrap_or("").trim().chars().take_while(|c| crate::model::seat_char(*c)).collect();
    // "bobby", in any letter case, signs and never asks (`chitin::acting_seat`): a `# from: bobby` line is no seat,
    // like an empty one.
    if word.is_empty() || word.eq_ignore_ascii_case(crate::approval::APPROVER) { FALLBACK_ASKER.into() } else { word }
}

pub fn spec_of(names: &crate::name::Spec, name: &str, script: &str) -> QueueSpec {
    let title = header(script, "title").map(str::trim).filter(|t| !t.is_empty()).unwrap_or(name).to_string();
    let from = header(script, "from");
    // An "Undo:" note in the script's comments, if the author wrote one.
    let undo = script.lines().take(30).filter(|l| l.starts_with('#')).find_map(|l| l.split_once("Undo:").map(|(_, u)| u.trim().to_string())).filter(|u| !u.is_empty());
    QueueSpec {
        name: names.declared(script, name),
        title,
        why: format!("{WHY_PREFIX}{name}); asked by {}.", from.unwrap_or("an unknown seat").trim()),
        asker: asker_of(from),
        kind: "legacy-script".into(),
        boundary: Some(Boundary::Session),
        reason: Some("imported from fleet-run and not yet classified: it ran in Bobby's session before, so it still does".into()),
        effect: "Unclassified: runs the imported script exactly as written, in Bobby's session. Read the script.".into(),
        undo: Some(undo.unwrap_or_else(|| "not declared by the script; read it before running".into())),
        script: Some(script.as_bytes().to_vec()),
        timeout_secs: Some(1800),
        // `# praxis-network: no` can only turn network off; any other value, or none, keeps it on, as every import was.
        network: header(script, "praxis-network").map(str::trim) != Some("no"),
        // `# praxis-dry-mode: yes`: the script honours PRAXIS_MODE=dry, so `praxis run` may run it dry. A dry run is
        // still signed (dry or apply), and this field, like network, is in the job's digest.
        dry_mode: header(script, "praxis-dry-mode").map(str::trim) == Some("yes"),
        // fleet-run's `# runs-on: anywhere` line; any other job stays on the node it was imported on.
        runs_on: (header(script, "runs-on").map(str::trim) == Some("anywhere")).then(|| "anywhere".to_string()),
        ..Default::default()
    }
}

const WHY_PREFIX: &str = "Imported from fleet-run (job ";

/// The fleet-run file name an imported job came from. Read from the `why` praxis itself wrote at
/// import (`spec_of`), never from the script's headers; only `legacy-script` jobs have one.
pub fn legacy_name(job: &Job) -> Option<&str> {
    if job.kind != "legacy-script" {
        return None;
    }
    job.why.strip_prefix(WHY_PREFIX)?.split_once(')').map(|(n, _)| n).filter(|n| !n.is_empty())
}

/// A praxis job id, or a fleet-run name (`fleet-run <id>` for the shim's week). An exact job id wins.
/// A name picks the newest import of it that is still open (waiting, awaiting hands, running), else
/// the newest import of it at all, so `log` and `show` keep working after it ran.
pub fn resolve(snap: &crate::fold::Snapshot, arg: &str) -> Option<String> {
    use crate::model::State;
    if snap.job(arg).is_some() {
        return Some(arg.to_string());
    }
    let named: Vec<&Job> = snap.jobs.iter().filter(|j| legacy_name(j) == Some(arg)).collect();
    let open = |j: &&&Job| matches!(snap.state_of(&j.id), State::Waiting | State::AwaitingHands | State::Running);
    named.iter().rev().find(open).or(named.last()).map(|j| j.id.clone())
}

/// The `*.sh` files directly in `dir` (not in `retired/` or any other folder), by file name.
fn scripts_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?.filter_map(|e| e.ok()).filter(|e| e.path().extension().map_or(false, |x| x == "sh") && e.file_type().map_or(false, |t| t.is_file())).map(|e| e.path()).collect();
    files.sort();
    Ok(files)
}

fn stem_of(p: &Path) -> String {
    p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()
}

/// A legacy job already made from these exact bytes.
fn imported_as<'a>(snap: &'a Snapshot, sha: &str) -> Option<&'a Job> {
    snap.jobs.iter().find(|x| x.script_sha256.as_deref() == Some(sha) && x.kind == "legacy-script")
}

/// Queues every `*.sh` in `dir` that is not already imported (matched by script hash). Returns (imported, skipped).
pub fn import_dir(j: &Journal, dir: &Path, names: &crate::name::Spec) -> Result<(Vec<Job>, Vec<String>)> {
    let snap = Snapshot::from_events(&j.load()?);
    let (mut done, mut skipped) = (vec![], vec![]);
    for path in scripts_in(dir)? {
        let name = stem_of(&path);
        let bytes = std::fs::read(&path)?;
        if imported_as(&snap, &sha256_hex(&bytes)).is_some() {
            skipped.push(format!("{name}: already imported"));
            continue;
        }
        done.push(ops::queue(j, spec_of(names, &name, &String::from_utf8_lossy(&bytes)), names)?);
    }
    Ok((done, skipped))
}

/// Item 18, over a fleet-decisions folder: each `*.sh` that declares `# job: <name>` (checked against the shared
/// spec) becomes a job under exactly that name, and the import is recorded (`ScriptImport`) so the script can be
/// retired after the job's first real run. Nothing is guessed: a script with no declared name, a bad one, or a name
/// two scripts declare is skipped with the reason. Again is idempotent: the same bytes add nothing; changed bytes
/// are a new version under the same name, which replaces (retires) the open earlier one and needs its own signature.
/// Returns (imported, skipped).
pub fn import_declared(j: &Journal, dir: &Path, names: &crate::name::Spec) -> Result<(Vec<Job>, Vec<String>)> {
    let dir = std::fs::canonicalize(dir).with_context(|| format!("read {}", dir.display()))?;
    let mut read = vec![];
    for path in scripts_in(&dir)? {
        let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let name = match names.declared_line(&String::from_utf8_lossy(&bytes)) {
            None => Err(format!("no `# job: <name>` line in its first {} lines; a script becomes a job only under the name it declares", names.declare_within)),
            Some(n) => names.check(&n).map(|_| n),
        };
        read.push((path, bytes, name));
    }
    fn file(p: &Path) -> String {
        p.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default()
    }
    let (mut done, mut skipped) = (vec![], vec![]);
    for (path, bytes, name) in &read {
        let name = match name {
            Ok(n) => n,
            Err(why) => {
                skipped.push(format!("{}: {why}", file(path)));
                continue;
            }
        };
        let same: Vec<String> = read.iter().filter(|r| matches!(&r.2, Ok(n) if n == name)).map(|r| file(&r.0)).collect();
        if same.len() > 1 {
            skipped.push(format!("{}: job name {name} is declared by {}; one name, one script", file(path), same.join(" and ")));
            continue;
        }
        match import_one(j, names, path, bytes, name)? {
            Ok(job) => done.push(job),
            Err(why) => skipped.push(format!("{}: {why}", file(path))),
        }
    }
    Ok((done, skipped))
}

/// One declared script: Ok(job), or Ok(Err(why it was skipped)).
fn import_one(j: &Journal, names: &crate::name::Spec, path: &Path, bytes: &[u8], name: &str) -> Result<std::result::Result<Job, String>> {
    let snap = Snapshot::from_events(&j.load()?);
    let sha = sha256_hex(bytes);
    if let Some(x) = imported_as(&snap, &sha) {
        return Ok(Err(format!("already imported as job {} ({}); the same bytes are not a new version", x.id, if x.name.is_empty() { &x.id } else { &x.name })));
    }
    if bytes.is_empty() {
        return Ok(Err("the script is empty".into()));
    }
    let from = path.to_string_lossy().to_string();
    // An earlier version: the newest job imported from this same file.
    let prev = snap.imports.iter().rev().find(|i| i.from == from).map(|i| i.job.clone());
    if let Some(p) = &prev {
        if snap.state_of(p) == State::Running {
            return Ok(Err(format!("it changed since job {p} was imported from it, and a run of that job is live; import again once it ends")));
        }
    }
    if let Some(held) = snap.open_named(name).into_iter().find(|o| Some(&o.id) != prev.as_ref()) {
        return Ok(Err(format!("job name {name} is held by open job {} ({}), which was not imported from this file; retire it first (praxis retire {} --reason ...)", held.id, snap.state_of(&held.id).as_str(), held.id)));
    }
    let mut spec = spec_of(names, &stem_of(path), &String::from_utf8_lossy(bytes));
    spec.supersedes = prev.clone();
    if let Some(p) = prev.as_deref().filter(|p| snap.is_open(p)) {
        ops::retire(j, p, "praxis", &format!("superseded: {from} changed, and its new version is imported"))?;
    }
    let job = match ops::queue(j, spec, names) {
        Ok(job) => job,
        Err(e) => return Ok(Err(format!("{e:#}"))),
    };
    j.append(&Event::ScriptImported { at: clock::now_iso(), import: ScriptImport { job: job.id.clone(), from, script_sha256: sha } })?;
    Ok(Ok(job))
}

/// What becomes of one imported script once its job has had its first real run: it moves (or, dry, would move)
/// from `from` to `to`, or it stays, and `kept` says why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retiring {
    pub job: String,
    pub run: String,
    pub from: PathBuf,
    pub to: PathBuf,
    pub kept: Option<String>,
}

impl Retiring {
    /// One plain line: `applied` says whether moves were made or only shown.
    pub fn line(&self, applied: bool) -> String {
        let (from, to) = (self.from.display(), self.to.display());
        match &self.kept {
            Some(why) => format!("kept {from} (job {}, run {}): {why}", self.job, self.run),
            None if applied => format!("retired {from} to {to} after run {} of job {}", self.run, self.job),
            None => format!("would retire {from} to {to} after run {} of job {}", self.run, self.job),
        }
    }
}

/// The first real run of `job` that finished with success: applied (not dry), exit 0, ended as done. A refusal, a
/// failed, killed, stopped or stale run never counts.
fn first_real_run<'a>(snap: &'a Snapshot, job: &str) -> Option<&'a crate::model::Run> {
    snap.runs.iter().find(|r| r.job == job && !r.dry && !r.is_refusal() && r.succeeded() && r.end_state() == RunState::Done)
}

/// `DIR/retired/<file>` for `DIR/<file>`: the fleet's convention.
pub fn retired_path(from: &Path) -> PathBuf {
    from.parent().unwrap_or(Path::new("/")).join("retired").join(from.file_name().unwrap_or_default())
}

/// Why a script whose job has run for real stays where it is, if it does.
fn why_kept(from: &Path, to: &Path, imported_sha: &str) -> Option<String> {
    let bytes = match std::fs::read(from) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some("it is no longer there".into()),
        Err(e) => return Some(format!("it cannot be read: {e}")),
    };
    let now = sha256_hex(&bytes);
    if now != imported_sha {
        return Some(format!("it changed since it was imported (sha256 {} now, {} at import); import it again, and the new version retires it after its own first real run", &now[..12], &imported_sha[..12.min(imported_sha.len())]));
    }
    if std::fs::symlink_metadata(to).is_ok() {
        return Some(format!("{} already exists, and nothing is overwritten", to.display()));
    }
    None
}

/// Moves `from` to `to` without ever overwriting: a hard link that fails if `to` exists, then the old name goes.
fn move_without_overwrite(from: &Path, to: &Path) -> std::io::Result<()> {
    if let Some(d) = to.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::hard_link(from, to)?;
    std::fs::remove_file(from)
}

/// Item 18's retire: each imported script (the newest import of its file, not yet retired) whose job has had its
/// first real successful run. With `apply` it is moved into `retired/` beside it and the move (from, to, run) is
/// recorded with that run; without, nothing moves and the list says what would. A script that changed since import,
/// is gone, or whose place in retired/ is taken stays, and says why. `job` limits it to one job (a run's completion).
pub fn retire_scripts(j: &Journal, job: Option<&str>, apply: bool) -> Result<Vec<Retiring>> {
    let snap = Snapshot::from_events(&j.load()?);
    let mut out = vec![];
    for (i, imp) in snap.imports.iter().enumerate() {
        if job.map_or(false, |x| x != imp.job) || snap.imports[i + 1..].iter().any(|n| n.from == imp.from) || snap.retired_scripts.iter().any(|r| r.job == imp.job) {
            continue;
        }
        let Some(run) = first_real_run(&snap, &imp.job) else { continue };
        let from = PathBuf::from(&imp.from);
        let to = retired_path(&from);
        let mut r = Retiring { job: imp.job.clone(), run: run.id.clone(), kept: why_kept(&from, &to, &imp.script_sha256), from, to };
        if apply && r.kept.is_none() {
            match move_without_overwrite(&r.from, &r.to) {
                Ok(()) => j.append(&Event::ScriptRetired { at: clock::now_iso(), retirement: ScriptRetirement { run: r.run.clone(), job: r.job.clone(), from: imp.from.clone(), to: r.to.to_string_lossy().to_string() } })?,
                Err(e) => r.kept = Some(format!("it could not be moved: {e}")),
            }
        }
        out.push(r);
    }
    Ok(out)
}

const STARTED_FROM: &str = "Started from ";

/// What `praxis start-script` found or made for a script.
#[derive(Clone, Debug)]
pub struct Started {
    pub job: Job,
    /// Queued just now: it needs its own signature.
    pub queued: bool,
    /// The open job of the same script it replaced (retired), if any.
    pub replaced: Option<String>,
}

/// `start-run <script> [args]` as a Praxis job (`praxis start-script`). The name is the one the script declares
/// (`# job: <name>`), else its file name, as start-run named it, checked against the shared spec. The same script
/// with the same arguments reuses its waiting job, and the signature that job may already have; anything else is a new
/// job that needs its own. An open job of that name from this same file (started, or imported, from it) that is not
/// running is replaced (retired); one from another file is a duplicate and refused, as start-run refused it; a live
/// run of the name refuses the start. A start records no import, so it never retires the script.
pub fn job_for_script(j: &Journal, names: &crate::name::Spec, script: &Path, args: &[String], asker: &str) -> Result<Started> {
    let path = std::fs::canonicalize(script).with_context(|| format!("no such script: {}", script.display()))?;
    if !path.is_file() {
        anyhow::bail!("not a file: {}", path.display());
    }
    let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    if bytes.is_empty() {
        anyhow::bail!("the script is empty: {}", path.display());
    }
    let text = String::from_utf8_lossy(&bytes).to_string();
    let name = names.declared(&text, &stem_of(&path));
    names.check(&name).map_err(|e| anyhow::anyhow!("refused: {name:?} is not a valid job name ({e}). Declare one near its top: # job: <name>"))?;
    let from = path.to_string_lossy().to_string();
    let why = format!("{STARTED_FROM}{from} (start-run).");
    let sha = sha256_hex(&bytes);
    let snap = Snapshot::from_events(&j.load()?);
    let ours = |x: &Job| x.why == why || snap.imports.iter().any(|i| i.job == x.id && i.from == from);
    let open = snap.open_named(&name);
    if let Some(live) = open.iter().find(|x| snap.state_of(&x.id) == State::Running) {
        anyhow::bail!("refused: {name} is already running (job {}). Check: praxis runs{}", live.id, ops::now_line(j, &snap, &live.id));
    }
    if let Some(other) = open.iter().find(|x| !ours(**x)) {
        anyhow::bail!("refused: {name} is also held by open job {} ({}), which did not come from {from}; one name, one script. Retire it first (once it is not running): praxis retire {} --reason ...", other.id, snap.state_of(&other.id).as_str(), other.id);
    }
    if let Some(same) = open.iter().rev().find(|x| snap.state_of(&x.id) == State::Waiting && x.script_sha256.as_deref() == Some(sha.as_str()) && x.manifest.args == args) {
        return Ok(Started { job: (*same).clone(), queued: false, replaced: None });
    }
    let mut replaced = None;
    for x in &open {
        let what = if x.script_sha256.as_deref() == Some(sha.as_str()) { "it was started again with other arguments, or after a failed run" } else { "it changed and was started again" };
        ops::retire(j, &x.id, "praxis", &format!("replaced: {from}: {what}"))?;
        replaced = Some(x.id.clone());
    }
    let mut spec = spec_of(names, &stem_of(&path), &text);
    spec.why = why;
    spec.asker = asker.to_string();
    spec.reason = Some("started with start-run, which ran it uncontained in Bobby's session, so it still does".into());
    spec.effect = format!("Unclassified: runs {from} exactly as written{}, in Bobby's session. Read the script.", if args.is_empty() { "" } else { ", with the arguments shown" });
    // start-run had no time limit; this is the longest a job may run.
    spec.timeout_secs = Some(86_400);
    spec.args = args.to_vec();
    spec.supersedes = replaced.clone();
    let job = ops::queue(j, spec, names)?;
    Ok(Started { job, queued: true, replaced })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_parenthetical_in_the_from_header_does_not_break_the_import() {
        let s = spec_of(&crate::name::tests::spec(), "x", "# title: do the thing (carefully)\n# from: personal-off-phobos-host-stint (the one that made this)\n# Undo: `ssh h sudo tailscale logout`\nset -e\n");
        assert_eq!(s.title, "do the thing (carefully)");
        assert_eq!(s.asker, "personal-off-phobos-host-stint");
        assert!(s.why.contains("(the one that made this)"), "the original text is kept as data: {}", s.why);
        assert_eq!(s.undo.as_deref(), Some("`ssh h sudo tailscale logout`"));
    }

    #[test]
    fn the_legacy_name_comes_from_praxis_own_why_not_from_headers() {
        let d = tempfile::tempdir().unwrap();
        let j = Journal::open(d.path().join("praxis")).unwrap();
        // A header that imitates the why prefix does not change the name.
        let job = ops::queue(&j, spec_of(&crate::name::tests::spec(), "real-name", "# title: Imported from fleet-run (job evil)\n# from: x\necho\n"), &crate::name::tests::spec()).unwrap();
        assert_eq!(legacy_name(&job), Some("real-name"));
        let mut other = job.clone();
        other.kind = "claim".into();
        assert_eq!(legacy_name(&other), None, "only legacy-script jobs carry a fleet-run name");
    }

    #[test]
    fn the_runs_on_anywhere_header_maps_to_the_signed_placement() {
        assert_eq!(spec_of(&crate::name::tests::spec(), "a", "# title: t\n# runs-on: anywhere\necho\n").runs_on.as_deref(), Some("anywhere"));
        assert_eq!(spec_of(&crate::name::tests::spec(), "a", "# title: t\n# runs-on: phobos\necho\n").runs_on, None, "only `anywhere` is honoured");
        assert_eq!(spec_of(&crate::name::tests::spec(), "a", "echo\n").runs_on, None);
    }

    #[test]
    fn a_missing_network_header_keeps_network_on_and_the_header_can_only_turn_it_off() {
        let names = crate::name::tests::spec();
        let net = |s: &str| spec_of(&names, "a", s).network;
        assert!(net("echo\n"), "no header: network stays on, as every import was");
        assert!(!net("# job: land/x\n# praxis-network: no\necho\n"));
        assert!(!net("# praxis-network:  no \necho\n"), "surrounding spaces are trimmed");
        for v in ["yes", "No", "off", "false", "", "no no"] {
            assert!(net(&format!("# praxis-network: {v}\necho\n")), "{v:?} is not `no`: network stays on");
        }
        let late = format!("{}# praxis-network: no\necho\n", "#\n".repeat(12));
        assert!(net(&late), "a header past the first 12 lines is not read");
    }

    #[test]
    fn the_dry_mode_header_is_read_only_as_yes() {
        let names = crate::name::tests::spec();
        let dry = |s: &str| spec_of(&names, "a", s).dry_mode;
        assert!(!dry("echo\n"), "no header: no dry mode, as before");
        assert!(dry("# praxis-dry-mode: yes\necho\n"));
        for v in ["no", "Yes", "true", ""] {
            assert!(!dry(&format!("# praxis-dry-mode: {v}\necho\n")), "{v:?} is not `yes`");
        }
    }

    #[test]
    fn manifest_headers_change_the_digest_the_signer_sees() {
        let d = tempfile::tempdir().unwrap();
        let j = Journal::open(d.path().join("praxis")).unwrap();
        let names = crate::name::tests::spec();
        let plain = ops::queue(&j, spec_of(&names, "a", "# job: land/a\necho\n"), &names).unwrap();
        let declared = ops::queue(&j, spec_of(&names, "b", "# job: land/b\n# praxis-network: no\n# praxis-dry-mode: yes\necho\n"), &names).unwrap();
        assert!(plain.manifest.network && !plain.manifest.dry_mode);
        assert!(!declared.manifest.network && declared.manifest.dry_mode);
        let mut flipped = declared.clone();
        flipped.manifest.network = true;
        assert_ne!(flipped.digest(), declared.digest(), "network is signed");
        let mut flipped = declared.clone();
        flipped.manifest.dry_mode = false;
        assert_ne!(flipped.digest(), declared.digest(), "dry mode is signed");
    }

    #[test]
    fn an_import_takes_the_name_the_script_declares() {
        let names = crate::name::tests::spec();
        assert_eq!(spec_of(&names, "LAND-home-2026-12-10", "#!/bin/sh\n# job: land/home\necho\n").name, "land/home");
        assert_eq!(spec_of(&names, "LAND-home-2026-12-10", "echo\n").name, "land-home-2026-12-10");
    }

    #[test]
    fn missing_or_hostile_headers_fall_back_safely() {
        let s = spec_of(&crate::name::tests::spec(), "fleet-node-start", "echo hi\n");
        assert_eq!((s.title.as_str(), s.asker.as_str()), ("fleet-node-start", FALLBACK_ASKER));
        assert!(s.undo.unwrap().contains("not declared"));
        assert_eq!(asker_of(Some("$(rm -rf ~)")), FALLBACK_ASKER);
        assert_eq!(asker_of(Some("bobby (by hand)")), FALLBACK_ASKER, "a script's `# from: bobby` never makes bobby the asker");
        for signer in ["Bobby", "BOBBY (by hand)", "bobby\u{200b}"] {
            assert_eq!(asker_of(Some(signer)), FALLBACK_ASKER, "{signer:?}");
        }
        assert_eq!(asker_of(Some("user:bobby")), "user", "a login form never names the signer");
        assert_eq!(asker_of(Some("seat_a b")), "seat_a");
    }

    #[test]
    fn import_is_once_and_unclassified_means_session() {
        let d = tempfile::tempdir().unwrap();
        let pending = d.path().join("pending");
        fs::create_dir_all(&pending).unwrap();
        fs::write(pending.join("exe-host-join.sh"), "# title: exe-host 2/3\n# from: personal-off-phobos-host-stint\nread -r x\n").unwrap();
        fs::write(pending.join("notes.txt"), "not a job").unwrap();
        fs::write(pending.join("b.sh"), "echo b\n").unwrap();
        let j = Journal::open(d.path().join("praxis")).unwrap();
        let (jobs, skipped) = import_dir(&j, &pending, &crate::name::tests::spec()).unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["b", "exe-host-join"], "no `# job:` line: the file name");
        assert!(skipped.is_empty());
        for job in &jobs {
            assert_eq!((job.kind.as_str(), job.manifest.boundary), ("legacy-script", Boundary::Session));
            assert!(job.manifest.reason.as_deref().unwrap().contains("not yet classified"));
        }
        let snap = crate::fold::Snapshot::from_events(&j.load().unwrap());
        let join = jobs.iter().find(|x| x.title == "exe-host 2/3").unwrap();
        assert_eq!(legacy_name(join), Some("exe-host-join"));
        assert_eq!(resolve(&snap, "exe-host-join").as_deref(), Some(join.id.as_str()), "a fleet-run name finds its import");
        assert_eq!(resolve(&snap, &join.id).as_deref(), Some(join.id.as_str()), "a praxis id is itself");
        assert_eq!(resolve(&snap, "nope"), None);
        let (again, skipped) = import_dir(&j, &pending, &crate::name::tests::spec()).unwrap();
        assert!(again.is_empty() && skipped.len() == 2, "a second import adds nothing");
        assert_eq!(fs::read_to_string(pending.join("b.sh")).unwrap(), "echo b\n", "the source is left untouched");
    }

    /// A fleet-decisions-shaped folder in a temp dir: scripts, a retired/ folder, and a file that is not a script.
    fn decisions(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf, Journal) {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("fleet-decisions");
        fs::create_dir_all(dir.join("retired")).unwrap();
        fs::write(dir.join("retired/old.sh"), "# job: land/old\necho old\n").unwrap();
        fs::write(dir.join("NOTES.md"), "# job: not/a-script\n").unwrap();
        for (f, body) in files {
            fs::write(dir.join(f), body).unwrap();
        }
        let j = Journal::open(d.path().join("praxis")).unwrap();
        (d, dir, j)
    }

    #[test]
    fn a_declared_import_names_jobs_from_their_job_line_and_skips_the_rest_with_a_reason() {
        let (_d, dir, j) = decisions(&[
            ("LAND-home-2026-12-10.sh", "#!/bin/sh\n# job: land/home\n# from: seat-a\necho home\n"),
            ("post-reviews.sh", "#!/bin/sh\n# job: post/reviews\necho post\n"),
            ("switch-orthrus.sh", "#!/bin/sh\necho no name\n"),
            ("bad.sh", "# job: Land/Home\necho\n"),
            ("push-a.sh", "# job: push/x\necho a\n"),
            ("push-b.sh", "# job: push/x\necho b\n"),
        ]);
        let (jobs, skipped) = import_declared(&j, &dir, &crate::name::tests::spec()).unwrap();
        assert_eq!(jobs.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["land/home", "post/reviews"], "exactly the declared names; nothing from retired/ or NOTES.md");
        for job in &jobs {
            assert_eq!((job.kind.as_str(), job.manifest.boundary), ("legacy-script", Boundary::Session));
        }
        let why = |f: &str| skipped.iter().find(|s| s.starts_with(&format!("{f}: "))).cloned().unwrap_or_else(|| panic!("{f} is not skipped: {skipped:?}"));
        assert!(why("switch-orthrus.sh").contains("no `# job: <name>` line"), "never guessed from the file name: {skipped:?}");
        assert!(why("bad.sh").contains("does not match fleet:job-name/1"), "{skipped:?}");
        assert!(why("push-a.sh").contains("declared by push-a.sh and push-b.sh") && why("push-b.sh").contains("declared by push-a.sh and push-b.sh"), "a duplicate name imports neither: {skipped:?}");
        assert_eq!(skipped.len(), 4, "{skipped:?}");
        let snap = Snapshot::from_events(&j.load().unwrap());
        assert_eq!(snap.imports.len(), 2);
        let home = snap.imports.iter().find(|i| i.job == jobs[0].id).unwrap();
        assert!(home.from.ends_with("fleet-decisions/LAND-home-2026-12-10.sh") && Path::new(&home.from).is_absolute(), "{}", home.from);
        assert_eq!(Some(home.script_sha256.as_str()), jobs[0].script_sha256.as_deref());
        assert!(dir.join("LAND-home-2026-12-10.sh").exists(), "an import moves nothing");
    }

    #[test]
    fn a_declared_reimport_is_idempotent_and_a_changed_script_is_a_new_version() {
        let (_d, dir, j) = decisions(&[("land-home.sh", "# job: land/home\necho one\n")]);
        let names = crate::name::tests::spec();
        let (first, _) = import_declared(&j, &dir, &names).unwrap();
        let (again, skipped) = import_declared(&j, &dir, &names).unwrap();
        assert!(again.is_empty(), "the same digest is no new job");
        assert!(skipped[0].contains(&format!("already imported as job {}", first[0].id)), "{skipped:?}");

        fs::write(dir.join("land-home.sh"), "# job: land/home\necho two\n").unwrap();
        let (second, skipped) = import_declared(&j, &dir, &names).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let (old, new) = (&first[0], &second[0]);
        assert_eq!(new.name, "land/home", "a new version under the same name");
        assert_eq!(new.supersedes.as_deref(), Some(old.id.as_str()));
        assert_ne!(new.digest(), old.digest(), "a changed script needs a new signature");
        let snap = Snapshot::from_events(&j.load().unwrap());
        assert_eq!(snap.state_of(&old.id), State::Retired, "the earlier version is retired, not renamed");
        assert_eq!(snap.open_named("land/home").iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), [new.id.as_str()]);
        assert!(import_declared(&j, &dir, &names).unwrap().0.is_empty(), "and that version imports once too");
    }

    fn run(job: &str, id: &str, exit: Option<i32>, summary: &str, dry: bool) -> crate::model::Run {
        crate::model::Run { id: id.into(), job: job.into(), name: String::new(), started_at: "a".into(), ended_at: "b".into(), exit, signal: None, spawn_error: None, boundary_used: Boundary::Session, env_digest: String::new(), output_digest: String::new(), output_bytes: 0, approval: None, summary: summary.into(), dry, started_by: None }
    }

    #[test]
    fn a_dry_run_a_failed_run_a_stale_run_and_a_changed_script_retire_nothing() {
        let (_d, dir, j) = decisions(&[("a.sh", "# job: land/a\necho a\n"), ("b.sh", "# job: land/b\necho b\n"), ("c.sh", "# job: land/c\necho c\n"), ("d.sh", "# job: land/d\necho d\n")]);
        let (jobs, _) = import_declared(&j, &dir, &crate::name::tests::spec()).unwrap();
        let id = |n: &str| jobs.iter().find(|x| x.name == n).unwrap().id.clone();
        for r in [
            run(&id("land/a"), "aaaaaaaaaaaa", Some(0), "exit 0", true),
            run(&id("land/b"), "bbbbbbbbbbbb", Some(1), "exit 1", false),
            run(&id("land/c"), "cccccccccccc", None, "stale: its process (pid 1) is gone and never recorded an end", false),
            run(&id("land/d"), "dddddddddddd", Some(0), "exit 0", false),
        ] {
            j.append(&Event::RunRecorded { at: clock::now_iso(), run: r }).unwrap();
        }
        fs::write(dir.join("d.sh"), "# job: land/d\necho d, edited after import\n").unwrap();
        let fates = retire_scripts(&j, None, true).unwrap();
        assert_eq!(fates.len(), 1, "only d's job ran for real: {fates:?}");
        let kept = fates[0].kept.as_deref().unwrap();
        assert!(kept.contains("changed since it was imported"), "it says why: {kept}");
        assert!(fates[0].line(true).starts_with("kept "), "{}", fates[0].line(true));
        for f in ["a.sh", "b.sh", "c.sh", "d.sh"] {
            assert!(dir.join(f).exists(), "{f} moved");
            assert!(!dir.join("retired").join(f).exists(), "{f} retired");
        }
        assert!(Snapshot::from_events(&j.load().unwrap()).retired_scripts.is_empty());
    }

    #[test]
    fn praxis_retire_without_apply_moves_nothing_and_with_it_moves_once() {
        let (_d, dir, j) = decisions(&[("land-a.sh", "# job: land/a\necho a\n")]);
        let (jobs, _) = import_declared(&j, &dir, &crate::name::tests::spec()).unwrap();
        assert!(retire_scripts(&j, None, true).unwrap().is_empty(), "nothing has run yet");
        j.append(&Event::RunRecorded { at: clock::now_iso(), run: run(&jobs[0].id, "aaaaaaaaaaaa", Some(0), "exit 0", false) }).unwrap();
        let dry = retire_scripts(&j, None, false).unwrap();
        assert_eq!((dry.len(), dry[0].kept.as_deref()), (1, None));
        assert!(dry[0].line(false).starts_with("would retire "), "{}", dry[0].line(false));
        assert!(dir.join("land-a.sh").exists() && !dir.join("retired/land-a.sh").exists(), "a dry retire moves nothing");
        assert!(Snapshot::from_events(&j.load().unwrap()).retired_scripts.is_empty(), "and records nothing");

        let done = retire_scripts(&j, None, true).unwrap();
        assert!(done[0].line(true).starts_with("retired "), "{}", done[0].line(true));
        assert!(!dir.join("land-a.sh").exists());
        assert_eq!(fs::read_to_string(dir.join("retired/land-a.sh")).unwrap(), "# job: land/a\necho a\n", "moved, never deleted");
        let snap = Snapshot::from_events(&j.load().unwrap());
        let rec = snap.script_retired_by("aaaaaaaaaaaa").unwrap();
        assert_eq!((rec.job.as_str(), Path::new(&rec.to)), (jobs[0].id.as_str(), retired_path(Path::new(&rec.from)).as_path()), "the move is in the run's record");
        assert!(retire_scripts(&j, None, true).unwrap().is_empty(), "once");
    }

    #[test]
    fn start_script_names_a_job_as_start_run_did_reuses_it_and_refuses_another_scripts_name() {
        let d = tempfile::tempdir().unwrap();
        let names = crate::name::tests::spec();
        let j = Journal::open(d.path().join("praxis")).unwrap();
        let a = d.path().join("LAND-x-2026-12-10.sh");
        fs::write(&a, "#!/bin/bash\n# job: land/x\necho a\n").unwrap();
        let fast = vec!["--fast".to_string()];
        let first = job_for_script(&j, &names, &a, &fast, "seat-a").unwrap();
        assert!(first.queued && first.replaced.is_none());
        assert_eq!((first.job.name.as_str(), &first.job.manifest.args, first.job.kind.as_str()), ("land/x", &fast, "legacy-script"));
        assert_eq!(first.job.manifest.boundary, Boundary::Session);

        let again = job_for_script(&j, &names, &a, &fast, "seat-a").unwrap();
        assert!(!again.queued, "the same script and arguments reuse the waiting job, and any signature it has");
        assert_eq!(again.job.id, first.job.id);

        let other = job_for_script(&j, &names, &a, &[], "seat-a").unwrap();
        assert!(other.queued, "other arguments are another job, signed on their own");
        assert_eq!(other.replaced.as_deref(), Some(first.job.id.as_str()));
        let snap = Snapshot::from_events(&j.load().unwrap());
        assert_eq!(snap.state_of(&first.job.id), State::Retired, "the waiting job of the same file is replaced, not left holding the name");
        assert_eq!(snap.open_named("land/x").len(), 1);

        let b = d.path().join("LAND-y.sh");
        fs::write(&b, "# job: land/x\necho b\n").unwrap();
        let e = job_for_script(&j, &names, &b, &[], "seat-a").unwrap_err().to_string();
        assert!(e.starts_with("refused: land/x is also held by open job ") && e.contains(&other.job.id), "a second script with the same name is a duplicate: {e}");

        let plain = d.path().join("tidy.sh");
        fs::write(&plain, "echo\n").unwrap();
        assert_eq!(job_for_script(&j, &names, &plain, &[], "seat-a").unwrap().job.name, "tidy", "no `# job:` line: its file name, as start-run named it");
        let bad = d.path().join("Bad_Name.sh");
        fs::write(&bad, "echo\n").unwrap();
        let e = job_for_script(&j, &names, &bad, &[], "seat-a").unwrap_err().to_string();
        assert!(e.contains("not a valid job name") && e.contains("# job: <name>"), "{e}");
        assert!(job_for_script(&j, &names, &d.path().join("gone.sh"), &[], "seat-a").unwrap_err().to_string().contains("no such script"));
        assert!(Snapshot::from_events(&j.load().unwrap()).imports.is_empty(), "a start records no import, so it never retires its script");
    }
}
