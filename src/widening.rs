//! What widens a job, read from its own signed fields (the manifest the digest binds), never from a flag a session
//! sets. Bobby's rule (2026-12-03, signing fatigue): batch the safe acts into one signature, name what was left
//! out, and sign each widening alone: permissions, credentials, sudo, network reach, the sandbox, enforcement hooks.
//! A job with no widening may share one signature with others (`approval::Batch`); a job with any is signed alone,
//! and a batch signature never covers it, whatever its text says (`approval::verify`).
use crate::model::{default_boundary, Boundary, Job};
use std::fmt;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Widening {
    /// `agent`: the job may use Bobby's key through his ssh agent.
    Agent,
    /// Credentials: the 1Password items it may read.
    Secrets(Vec<String>),
    /// It needs sudo or root on the node (a required capability).
    Sudo(String),
    /// It may reach the network (off by default).
    Network,
    /// The sandbox is off: boundary `session`, uncontained in Bobby's session.
    Uncontained,
    /// Boundary `none`: no containment is declared, and undeclared is never safe (it runs unconfined).
    Undeclared,
    /// Boundary `vm` or `remote`: it runs elsewhere, where the manifest's network and mounts are not enforced.
    Unenforced(Boundary),
    /// The sandbox is looser than its kind gets by default.
    LooserThanKind { kind: String, boundary: Boundary, default: Boundary },
    /// A writable mount that reaches hooks or settings (Claude's, git's, sudoers): the enforcement itself.
    Hooks(String),
    /// Kind `seat`: no deadline; it stands until stopped and praxis starts it again after each exit.
    Seat,
}

impl fmt::Display for Widening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Widening::Agent => write!(f, "uses Bobby's key through his ssh agent"),
            Widening::Secrets(s) => write!(f, "reads credentials: {}", s.join(", ")),
            Widening::Sudo(c) => write!(f, "needs {c} on the node"),
            Widening::Network => write!(f, "reaches the network"),
            Widening::Uncontained => write!(f, "the sandbox is off: it runs uncontained in Bobby's session"),
            Widening::Undeclared => write!(f, "its boundary is none: no containment is declared, so it runs unconfined"),
            Widening::Unenforced(b) => write!(f, "its boundary is {}: it runs elsewhere, where its network and mounts are not enforced", b.as_str()),
            Widening::LooserThanKind { kind, boundary, default } => write!(f, "the sandbox is looser than its kind's: {kind} runs at {} and this job at {}", default.as_str(), boundary.as_str()),
            Widening::Hooks(p) => write!(f, "may change enforcement hooks or settings: writes {p}"),
            Widening::Seat => write!(f, "it is a seat: no deadline, it runs until stopped and starts again after each exit"),
        }
    }
}

/// Capabilities that mean root on the node.
const SUDO: &[&str] = &["sudo", "root"];

/// Path parts where enforcement lives: Claude's hooks and permission settings, git hooks.
const HOOK_PARTS: &[&str] = &["hooks", ".claude", ".githooks", "sudoers", "sudoers.d"];

/// A writable mount that reaches enforcement or the record it is checked against: one under a hooks or settings
/// dir, or one wide enough to hold them. Fails closed: a path that is not plain and absolute counts. In a home, any
/// dot-dir (~/.config, ~/.local: chitin's approvals and Praxis's own state) and ~/Library (LaunchAgents) count;
/// so do /etc, /private/etc, root's home, /Library's launch dirs, and the dirs above them.
fn reaches_hooks(path: &str) -> bool {
    if !path.starts_with('/') {
        return true;
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| *p == "." || *p == ".." || HOOK_PARTS.contains(p)) {
        return true;
    }
    match parts.as_slice() {
        [] | ["Users"] | ["home"] | ["Users" | "home", _] => true,
        ["Users" | "home", _, d, ..] if d.starts_with('.') || *d == "Library" => true,
        ["etc", ..] | ["root", ..] | ["var"] | ["var", "root", ..] | ["private"] | ["private", "etc", ..] | ["private", "var"] | ["private", "var", "root", ..] => true,
        ["Library"] | ["Library", "LaunchAgents" | "LaunchDaemons", ..] => true,
        _ => false,
    }
}

/// Every way this job widens what it may do, each with its reason. Empty: it is safe to batch.
pub fn widenings(job: &Job) -> Vec<Widening> {
    let m = &job.manifest;
    let mut v = vec![];
    if job.kind == crate::model::SEAT_KIND {
        v.push(Widening::Seat);
    }
    if m.agent {
        v.push(Widening::Agent);
    }
    if !m.secrets.is_empty() {
        v.push(Widening::Secrets(m.secrets.clone()));
    }
    if let Some(r) = &m.requires {
        for c in r.capabilities.iter().filter(|c| SUDO.contains(&c.as_str())) {
            v.push(Widening::Sudo(c.clone()));
        }
    }
    if m.network {
        v.push(Widening::Network);
    }
    // Batch-safe only when its containment really bounds it: only the sandbox enforces the manifest here.
    match m.boundary {
        Boundary::Session => v.push(Widening::Uncontained),
        Boundary::None => v.push(Widening::Undeclared),
        Boundary::Vm | Boundary::Remote => v.push(Widening::Unenforced(m.boundary)),
        Boundary::Sandbox => {}
    }
    if let Some(d) = default_boundary(&job.kind).filter(|d| m.boundary != Boundary::Session && m.boundary < *d) {
        v.push(Widening::LooserThanKind { kind: job.kind.clone(), boundary: m.boundary, default: d });
    }
    for mt in m.mounts.iter().filter(|mt| mt.rw && reaches_hooks(&mt.path)) {
        v.push(Widening::Hooks(mt.path.clone()));
    }
    v
}

/// The reasons as one line, for the signed text and the command's output.
pub fn reasons(w: &[Widening]) -> String {
    w.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::tests::job;
    use crate::model::{Mount, Requires};

    /// A job the sandbox bounds: the only boundary that can be batch-safe.
    fn sandboxed() -> Job {
        let mut j = job("0123456789ab", "t", None, false);
        j.manifest.boundary = Boundary::Sandbox;
        j
    }

    #[test]
    fn a_seat_is_a_widening_even_in_the_sandbox() {
        let mut j = sandboxed();
        j.kind = crate::model::SEAT_KIND.into();
        j.manifest.timeout_secs = 0;
        assert_eq!(widenings(&j), vec![Widening::Seat], "no deadline is signed alone, never batched");
        assert!(reasons(&widenings(&j)).contains("runs until stopped"));
    }

    #[test]
    fn a_plain_job_at_its_kinds_boundary_widens_nothing() {
        let j = sandboxed();
        assert_eq!(widenings(&j), Vec::<Widening>::new());
        let mut sandboxed = j.clone();
        sandboxed.kind = "build".into();
        sandboxed.manifest.boundary = Boundary::Sandbox;
        sandboxed.manifest.mounts = vec![Mount { path: "/Users/example/src/praxis".into(), rw: true }, Mount { path: "/Users/example".into(), rw: false }];
        assert_eq!(widenings(&sandboxed), Vec::<Widening>::new(), "a writable repo mount and a read-only home are not widenings");
    }

    #[test]
    fn each_widening_is_named_with_its_reason() {
        let base = sandboxed();
        fn with_base(base: &Job, f: impl Fn(&mut Job)) -> Vec<Widening> {
            let mut j = base.clone();
            f(&mut j);
            widenings(&j)
        }
        assert_eq!(with_base(&base, |j| j.manifest.agent = true), vec![Widening::Agent]);
        assert_eq!(with_base(&base, |j| j.manifest.secrets = vec!["gh-token".into()]), vec![Widening::Secrets(vec!["gh-token".into()])]);
        for cap in ["sudo", "root"] {
            assert_eq!(with_base(&base, |j| j.manifest.requires = Some(Requires { capabilities: vec!["gpu".into(), cap.into()], ..Default::default() })), vec![Widening::Sudo(cap.into())]);
        }
        assert_eq!(with_base(&base, |j| j.manifest.requires = Some(Requires { capabilities: vec!["gpu".into()], ..Default::default() })), Vec::<Widening>::new(), "a capability that is not root is not a widening");
        assert_eq!(with_base(&base, |j| j.manifest.network = true), vec![Widening::Network]);
        assert_eq!(with_base(&base, |j| j.manifest.boundary = Boundary::Session), vec![Widening::Uncontained]);
        assert_eq!(with_base(&base, |j| j.kind = "untrusted".into()), vec![Widening::LooserThanKind { kind: "untrusted".into(), boundary: Boundary::Sandbox, default: Boundary::Vm }]);
        for p in ["/Users/example/.claude/hooks", "/Users/example/.claude", "/x/repo/.git/hooks", "/x/repo/.githooks", "/etc/sudoers.d", "/", "/etc", "/Users/example", "/home/example", "/root"] {
            assert_eq!(with_base(&base, |j| j.manifest.mounts = vec![Mount { path: p.into(), rw: true }]), vec![Widening::Hooks(p.into())], "{p}");
            assert_eq!(with_base(&base, |j| j.manifest.mounts = vec![Mount { path: p.into(), rw: false }]), Vec::<Widening>::new(), "reading {p} changes nothing");
        }
        // the record and the enforcement Praxis is checked against: chitin's approvals, Praxis's own state, seats'
        // settings, launch agents and daemons, /etc behind its macOS name; and any path that cannot be judged
        for p in ["/Users/example/.local/state/chitin/jobs", "/Users/example/.local/state/praxis", "/Users/example/.config/claude-x", "/home/example/.config", "/Users/example/Library/LaunchAgents", "/Users/example/Library", "/private/etc", "/private/etc/pam.d", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/var/root/x", "/private/var/root", "relative/dir", "/Users/example/src/../.config", "/x/./y"] {
            assert_eq!(with_base(&base, |j| j.manifest.mounts = vec![Mount { path: p.into(), rw: true }]), vec![Widening::Hooks(p.into())], "{p}");
        }
        for p in ["/Users/example/src/praxis", "/home/example/work/repo", "/tmp/build", "/Users/example/src/.hidden-is-fine-below-a-repo"] {
            assert_eq!(with_base(&base, |j| j.manifest.mounts = vec![Mount { path: p.into(), rw: true }]), Vec::<Widening>::new(), "a repo or scratch mount is not a widening: {p}");
        }
        // every reason reads as plain words, and several are all named
        let mut all = base.clone();
        all.manifest.agent = true;
        all.manifest.network = true;
        all.manifest.secrets = vec!["op-item".into()];
        let r = reasons(&widenings(&all));
        assert_eq!(r, "uses Bobby's key through his ssh agent; reads credentials: op-item; reaches the network");
        assert!(Widening::Uncontained.to_string().contains("sandbox is off") && Widening::Hooks("/etc".into()).to_string().contains("hooks"));
    }

    #[test]
    fn only_a_boundary_that_really_bounds_the_job_can_be_batched() {
        // none is undeclared, and undeclared is never safe; vm and remote do not enforce the manifest here
        let mut j = sandboxed();
        j.manifest.boundary = Boundary::None;
        assert_eq!(widenings(&j), vec![Widening::Undeclared], "a claim at its kind's own boundary none still widens");
        assert!(Widening::Undeclared.to_string().contains("boundary is none"));
        j.kind = "build".into();
        assert_eq!(widenings(&j), vec![Widening::Undeclared, Widening::LooserThanKind { kind: "build".into(), boundary: Boundary::None, default: Boundary::Sandbox }]);
        for b in [Boundary::Vm, Boundary::Remote] {
            let mut j = sandboxed();
            j.manifest.boundary = b;
            assert_eq!(widenings(&j), vec![Widening::Unenforced(b)], "{}", b.as_str());
        }
        j.manifest.boundary = Boundary::Session;
        assert_eq!(widenings(&j), vec![Widening::Uncontained], "session is named once, as uncontained");
    }
}
