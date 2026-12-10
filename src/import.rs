//! The one-time read of fleet-run's pending jobs (`~/.local/state/fleet-run/pending/*.sh`).
//! The `# title:`, `# from:` and `# runs-on:` headers and an `Undo:` comment are read tolerantly, once, into
//! the job's title, asker, placement and undo, which the signature then covers; nothing about a job is
//! derived from parsing them later.
use crate::ops::{self, QueueSpec};
use crate::journal::Journal;
use crate::model::{Boundary, Job};
use anyhow::{Context, Result};
use std::path::Path;

pub const FALLBACK_ASKER: &str = "claude-break-glass";

fn header<'a>(script: &'a str, key: &str) -> Option<&'a str> {
    script.lines().take(12).find_map(|l| l.strip_prefix(&format!("# {key}: ")))
}

/// A seat name from the front of a `# from:` value, which may carry free text like "(from x)".
pub fn asker_of(from: Option<&str>) -> String {
    let word: String = from.unwrap_or("").trim().chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    if word.is_empty() { FALLBACK_ASKER.into() } else { word }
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
        network: true,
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

/// Queues every `*.sh` in `dir` that is not already imported (matched by script hash). Returns (imported, skipped).
pub fn import_dir(j: &Journal, dir: &Path, names: &crate::name::Spec) -> Result<(Vec<Job>, Vec<String>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?.filter_map(|e| e.ok()).filter(|e| e.path().extension().map_or(false, |x| x == "sh") && e.file_type().map_or(false, |t| t.is_file())).collect();
    files.sort_by_key(|e| e.file_name());
    let snap = crate::fold::Snapshot::from_events(&j.load()?);
    let (mut done, mut skipped) = (vec![], vec![]);
    for e in files {
        let name = e.path().file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let bytes = std::fs::read(e.path())?;
        let sha = crate::digest::sha256_hex(&bytes);
        if snap.jobs.iter().any(|x| x.script_sha256.as_deref() == Some(&sha) && x.kind == "legacy-script") {
            skipped.push(format!("{name}: already imported"));
            continue;
        }
        done.push(ops::queue(j, spec_of(names, &name, &String::from_utf8_lossy(&bytes)), names)?);
    }
    Ok((done, skipped))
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
}
