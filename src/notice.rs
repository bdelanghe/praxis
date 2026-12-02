//! The notification that asks Bobby to sign a job: "a notification, a click and a launch" (Bobby 2026-11-25).
//!
//! `praxis queue` writes one notice per job (`$PRAXIS_STATE/notices/<job>.json`: the job, its title, its asker and the
//! sign-page link for the chitin intent). The runner, a launchd agent with no window, posts each notice through
//! chitin's doorbell (`chitin notify`, as praxis's own seat) and marks it shown. Bobby's surfaces (Allie's feed, push) show
//! it; no ad-hoc macOS banner (Bobby 2026-10-17: one channel, chitin). Posting takes no focus and types nothing. Bobby's click opens
//! the passkey sign page in his browser: that is his own act, and the only thing the click does. Nothing runs on the
//! click; the job runs when his signed approval reaches praxis's chitin inbox.
//!
//! argv only, no shell. The notice carries ids and the title, never the script or a secret.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Notice {
    pub job: String,
    pub title: String,
    pub asker: String,
    /// The passkey sign page for this job's chitin intent (https only).
    pub url: String,
}

fn plain_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn dir(state: &Path) -> PathBuf {
    state.join("notices")
}

/// Writes the notice for one job (atomically, replacing an older one for the same job).
pub fn enqueue(dir: &Path, n: &Notice) -> Result<()> {
    if !plain_id(&n.job) {
        bail!("job id {:?} is not plain", n.job);
    }
    if !n.url.starts_with("https://") {
        bail!("a notice opens only an https sign page, not {:?}", n.url);
    }
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp", n.job));
    std::fs::write(&tmp, serde_json::to_vec(n)?)?;
    std::fs::rename(&tmp, dir.join(format!("{}.json", n.job))).context("write notice")?;
    Ok(())
}

/// Notices not yet shown, oldest job id first. A file that does not parse is left alone and skipped.
pub fn pending(dir: &Path) -> Vec<(PathBuf, Notice)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<(PathBuf, Notice)> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map_or(false, |x| x == "json"))
        .filter_map(|p| {
            let n: Notice = serde_json::from_slice(&std::fs::read(&p).ok()?).ok()?;
            (plain_id(&n.job) && n.url.starts_with("https://")).then_some((p, n))
        })
        .collect();
    v.sort_by(|a, b| a.1.job.cmp(&b.1.job));
    v
}

fn one_line(s: &str, max: usize) -> String {
    let t: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() <= max { t } else { format!("{}…", t.chars().take(max - 1).collect::<String>()) }
}

/// chitin's doorbell (the default poster): `chitin notify <title> --as <praxis seat> --body .. --url .. --severity attention
/// --dedupe praxis-<job>`. It reaches Bobby's own surfaces (Allie's feed, push) with the sign page as the deep link.
/// chitin refuses it unless `as_seat` is a declared seat with a key (socket-only identity cannot publish).
pub fn chitin_argv(n: &Notice, as_seat: &str) -> Vec<String> {
    vec![
        "notify".into(),
        "Praxis: sign to run".into(),
        "--as".into(),
        as_seat.into(),
        "--body".into(),
        one_line(&format!("Job: {} (from {})", n.title, n.asker), 200),
        "--url".into(),
        n.url.clone(),
        "--severity".into(),
        "attention".into(),
        "--dedupe".into(),
        format!("praxis-{}", n.job),
    ]
}

/// Posts every pending notice with `notifier` (chitin, or a stand-in in tests) and marks each one shown (`.shown`). Returns (job, outcome).
pub fn show_all(dir: &Path, notifier: &Path) -> Vec<(String, Result<()>)> {
    pending(dir)
        .into_iter()
        .map(|(p, n)| {
            let r = (|| {
                let mut c = Command::new(notifier);
                c.args(chitin_argv(&n, &crate::chitin::title())).env_clear().stdin(Stdio::null());
                // Only what a poster needs to find its own config and state; chitin reads its seat key from these.
                for k in ["HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "CHITIN_STATE_DIR"] {
                    if let Ok(v) = std::env::var(k) {
                        c.env(k, v);
                    }
                }
                let out = c.output().with_context(|| format!("start {}", notifier.display()))?;
                if !out.status.success() {
                    // chitin prints its refusals on stdout; say whichever stream has words.
                    let (e, o) = (String::from_utf8_lossy(&out.stderr).trim().to_string(), String::from_utf8_lossy(&out.stdout).trim().to_string());
                    bail!("{} exited {}: {}", notifier.display(), out.status, if e.is_empty() { o } else { e });
                }
                std::fs::rename(&p, p.with_extension("shown"))?;
                Ok(())
            })();
            (n.job, r)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn n(job: &str) -> Notice {
        Notice { job: job.into(), title: "-rf [list]\nline two".into(), asker: "seat-a".into(), url: "https://basis.example/approve/3de5a1304cc4".into() }
    }

    #[test]
    fn chitin_is_the_doorbell_with_the_sign_page_as_its_link() {
        let a = chitin_argv(&n("0123456789ab"), "praxis");
        let at = |f: &str| a[a.iter().position(|x| x == f).unwrap() + 1].clone();
        assert_eq!(&a[..2], ["notify", "Praxis: sign to run"]);
        assert_eq!(at("--url"), "https://basis.example/approve/3de5a1304cc4");
        assert_eq!(at("--dedupe"), "praxis-0123456789ab");
        assert_eq!(at("--body"), "Job: -rf [list] line two (from seat-a)");
        assert_eq!(at("--as"), "praxis");
    }

    #[test]
    fn enqueue_refuses_odd_ids_and_non_https_links() {
        let d = tempfile::tempdir().unwrap();
        assert!(enqueue(d.path(), &Notice { job: "../x".into(), ..n("a") }).is_err());
        assert!(enqueue(d.path(), &Notice { url: "praxis://job/a".into(), ..n("a") }).is_err());
        assert!(pending(d.path()).is_empty());
    }

    #[test]
    fn show_all_posts_each_notice_once() {
        let d = tempfile::tempdir().unwrap();
        let notices = d.path().join("notices");
        enqueue(&notices, &n("bbbbbbbbbbbb")).unwrap();
        enqueue(&notices, &n("aaaaaaaaaaaa")).unwrap();
        std::fs::write(notices.join("junk.json"), "nope").unwrap();
        let log = d.path().join("log");
        let fake = d.path().join("chitin");
        std::fs::write(&fake, format!("#!/bin/sh\nfor a in \"$@\"; do printf '%s|' \"$a\"; done >> {}\necho >> {}\n", log.display(), log.display())).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = show_all(&notices, &fake);
        assert_eq!(out.iter().map(|(j, r)| (j.as_str(), r.is_ok())).collect::<Vec<_>>(), [("aaaaaaaaaaaa", true), ("bbbbbbbbbbbb", true)]);
        let posted = std::fs::read_to_string(&log).unwrap();
        assert_eq!(posted.lines().count(), 2);
        assert!(posted.contains("--url|https://basis.example/approve/3de5a1304cc4|"));
        assert!(show_all(&notices, &fake).is_empty(), "a shown notice is not posted again");
        assert!(notices.join("junk.json").exists(), "junk is left alone");
    }

    #[test]
    fn a_failed_post_stays_pending() {
        let d = tempfile::tempdir().unwrap();
        enqueue(d.path(), &n("aaaaaaaaaaaa")).unwrap();
        let out = show_all(d.path(), Path::new("/definitely/not/chitin"));
        assert!(out[0].1.is_err());
        assert_eq!(pending(d.path()).len(), 1);
    }
}
