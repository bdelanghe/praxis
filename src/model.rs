//! The data: what an agent prepares (Job + Manifest), what happens to it (State, Run).
//!
//! Containment is two things, kept apart (PLAN section 4): the *environment* (a pinned nix closure on
//! PATH; fixes "gh not found") and the *boundary* (what the job can reach). A devshell is not a boundary.
use crate::digest::canonical_digest;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// Ordered loosest to tightest, so `a < b` reads "a is looser than b".
/// `Session`: as Bobby, on phobos, unpinned environment (needs a reason). `None`: as Bobby, on phobos,
/// pinned environment. Then sandbox-exec, a Lima VM, and off machine.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Boundary {
    Session,
    None,
    Sandbox,
    Vm,
    Remote,
}

impl Boundary {
    pub fn parse(s: &str) -> Option<Boundary> {
        Some(match s {
            "session" => Boundary::Session,
            "none" => Boundary::None,
            "sandbox" => Boundary::Sandbox,
            "vm" => Boundary::Vm,
            "remote" => Boundary::Remote,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Boundary::Session => "session",
            Boundary::None => "none",
            Boundary::Sandbox => "sandbox",
            Boundary::Vm => "vm",
            Boundary::Remote => "remote",
        }
    }
}

/// Job kinds and the default boundary each gets (PLAN section 4). Looser than the default needs a reason.
pub const KINDS: &[(&str, Boundary)] = &[
    ("claim", Boundary::None),
    ("repo-op", Boundary::Sandbox),
    ("build", Boundary::Sandbox),
    ("untrusted", Boundary::Vm),
    ("host-ceremony", Boundary::None),
    ("legacy-script", Boundary::Session),
    ("needs-session", Boundary::Session),
    // A seat stands until stopped: no deadline (timeout_secs 0), and praxis starts it again after it exits.
    ("seat", Boundary::None),
];

/// The kind that stands until stopped and is started again when it exits.
pub const SEAT_KIND: &str = "seat";

pub fn default_boundary(kind: &str) -> Option<Boundary> {
    KINDS.iter().find(|(k, _)| *k == kind).map(|(_, b)| *b)
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Mount {
    pub path: String,
    pub rw: bool,
}

/// A typed value the app/CLI collects from Bobby at run time (replaces a script's `read`).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum InputKind {
    /// letters, digits, `-` and `_`
    Word,
    Digits,
    /// no control characters (Cc), at most 500 chars. Other characters a reader cannot see (Cf such as U+202E, a
    /// variation selector such as U+FE0F) are data and kept as they are: they are escaped where text is shown
    /// (`chitin::Shown`), and the apply hint prints them as `\xHH` bytes in `$'…'` (`ops::paste_word`), never rewritten.
    Text,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct InputSpec {
    pub name: String,
    pub kind: InputKind,
}

impl InputSpec {
    pub fn check(&self, v: &str) -> Result<(), String> {
        let ok = match self.kind {
            InputKind::Word => !v.is_empty() && v.len() <= 200 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            InputKind::Digits => !v.is_empty() && v.len() <= 40 && v.chars().all(|c| c.is_ascii_digit()),
            InputKind::Text => !v.is_empty() && v.chars().count() <= 500 && !v.chars().any(|c| c.is_control()),
        };
        if ok { Ok(()) } else { Err(format!("input {} is not a valid {:?}", self.name, self.kind).to_lowercase()) }
    }
}

/// What a node must have to run the job (RECOMMEND-2026-11-07-fleet-design-oxide.md section 3). Inside the
/// signed digest: loosening it is a new signature, like loosening the boundary. `place` matches nodes against it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct Requires {
    /// "macos" or "linux"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// "aarch64" or "x86_64"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_mem_gb: Option<u32>,
    #[serde(default)]
    pub gui_session: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Money the job may cost, in whole currency units; 0 = must be free.
    #[serde(default)]
    pub max_cost: u32,
    /// The heavy work the job does (`place::WORK_KINDS`: build, compile, test, nix, large-clone, heavy). A node's limits
    /// refuse some of it or run it one job at a time. Empty is left out, so requires without it digest as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub work: Vec<String>,
}

/// Estimates, for locality and transfer decisions later. Not enforced.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DataEstimate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Manifest {
    pub boundary: Boundary,
    /// Why this boundary, when it is `session` or looser than the kind's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The pinned flake the PATH dirs were resolved from (recorded, shown in review).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flake: Option<String>,
    /// PATH, in order. Absolute `/nix/store/...` dirs unless the boundary is `session`; a `remote` job may also list
    /// the target's own system dirs (`REMOTE_SYSTEM_DIRS`), with or without a store dir.
    #[serde(default)]
    pub path: Vec<String>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    /// 1Password item names this job may read. Never values.
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub inputs: Vec<InputSpec>,
    pub effect: String,
    /// Manual undo text, or what the undo script does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_script_sha256: Option<String>,
    pub timeout_secs: u64,
    /// Where a `vm` or `remote` job runs: a Lima instance name, or `[user@]host` for ssh. Part of the
    /// signed digest, so moving a job to another machine needs a new signature. None for local boundaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires: Option<Requires>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DataEstimate>,
    /// Which node may run the job: `anywhere`, or a node id. Signed: moving a job to another node needs a new
    /// signature. None = it runs where it was queued and is never pushed anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_on: Option<String>,
    /// The script honors `PRAXIS_MODE=dry`: run that way it changes nothing and says what an apply would do.
    /// Signed like the rest. Without it a dry run does not run the script at all (`ops::run_job`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_mode: bool,
    /// The script's own arguments, after its path (`start-run <script> [args]`, `praxis start-script`). Signed: other
    /// arguments are another job. Empty for every job queued before them, so their digests are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// The job may use Bobby's key through his ssh agent: the caller's agent socket (`SSH_AUTH_SOCK`, the socket
    /// only, never a key file) is passed in. Off by default and signed: left out of the digest when off, so a
    /// signature for a job without it never covers one with it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent: bool,
    /// The node whose `praxis serve-starts` pass starts the job as soon as Bobby's signature arrives: he signs on
    /// his phone and nobody is at a terminal. Signed, and written into the text he signs as its start line (see
    /// `approval::StartRule`). Left out of the digest when unset, so jobs signed before it digest as they did.
    /// None = Bobby starts it himself (`praxis run` at a terminal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_on_sign: Option<String>,
}

/// A plain node id: no leading dash, no user part, no shell or option syntax, no space.
pub fn node_ok(s: &str) -> bool {
    target_ok(s) && !s.contains('@')
}

/// What a run is for: `Dry` changes nothing, `Apply` does the job's effect. `praxis run` is dry unless
/// `--apply` is given, and the signed text says which mode Bobby signed (`approval::intent_text_for`).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Dry,
    Apply,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Dry => "dry",
            Mode::Apply => "apply",
        }
    }
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "dry" => Some(Mode::Dry),
            "apply" => Some(Mode::Apply),
            _ => None,
        }
    }
}

/// The system dirs a `remote` job may list on its PATH besides store paths. A box with no Nix (a Planar one, made from
/// a golden image: the image is its pin) has its tools here; they are the target's, named in the signed manifest.
pub const REMOTE_SYSTEM_DIRS: [&str; 6] = ["/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/bin", "/sbin"];

/// A plain instance, host or node name: no leading dash, no shell or option syntax.
pub fn target_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
}

fn var_name_ok(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f.is_ascii_uppercase() || f == '_') && c.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') && s.len() <= 64
}
fn word_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
fn abs_clean(p: &str) -> bool {
    p.starts_with('/') && !p.split('/').any(|s| s == "..") && !p.contains('\0') && !p.contains(':')
}

impl Manifest {
    pub fn validate(&self, kind: &str) -> Result<(), String> {
        let def = default_boundary(kind).ok_or_else(|| format!("unknown kind {kind}; one of {}", KINDS.iter().map(|k| k.0).collect::<Vec<_>>().join(", ")))?;
        if self.effect.trim().is_empty() {
            return Err("a job declares its effect".into());
        }
        if self.undo.as_deref().map_or(true, |u| u.trim().is_empty()) && self.undo_script_sha256.is_none() {
            return Err("a job declares its undo (text, or an undo script)".into());
        }
        if kind == SEAT_KIND {
            if self.timeout_secs != 0 {
                return Err("a seat stands until stopped: timeout_secs is 0".into());
            }
        } else if self.timeout_secs == 0 || self.timeout_secs > 86_400 {
            return Err("timeout_secs is 1..86400".into());
        }
        let reason_ok = self.reason.as_deref().map_or(false, |r| !r.trim().is_empty());
        if self.boundary == Boundary::Session && !reason_ok {
            return Err("boundary session needs a reason (why this must run uncontained in Bobby's session)".into());
        }
        if self.boundary < def && !reason_ok {
            return Err(format!("kind {kind} defaults to boundary {}; {} is looser and needs a reason", def.as_str(), self.boundary.as_str()));
        }
        if let Some(r) = &self.runs_on {
            if r != "anywhere" && !target_ok(r) {
                return Err(format!("runs_on {r:?} is `anywhere` or a plain node id"));
            }
        }
        if let Some(r) = &self.requires {
            if r.os.as_deref().map_or(false, |o| o != "macos" && o != "linux") {
                return Err("requires.os is macos or linux".into());
            }
            if r.arch.as_deref().map_or(false, |a| a != "aarch64" && a != "x86_64") {
                return Err("requires.arch is aarch64 or x86_64".into());
            }
            if r.min_mem_gb.map_or(false, |m| m == 0 || m > 4096) {
                return Err("requires.min_mem_gb is 1..4096".into());
            }
            if let Some(c) = r.capabilities.iter().find(|c| !word_ok(c)) {
                return Err(format!("capability {c:?} is not a plain name"));
            }
            if let Some(w) = r.work.iter().find(|w| !crate::place::WORK_KINDS.contains(&w.as_str())) {
                return Err(format!("work {w:?} is one of {}", crate::place::WORK_KINDS.join(", ")));
            }
        }
        match (self.boundary, &self.target) {
            (Boundary::Vm | Boundary::Remote, None) => return Err(format!("boundary {} needs a target (a Lima instance, or a host for ssh)", self.boundary.as_str())),
            (Boundary::Vm | Boundary::Remote, Some(t)) if !target_ok(t) => return Err(format!("target {t:?} is not a plain instance or host name")),
            (Boundary::Vm | Boundary::Remote, Some(_)) => {}
            (_, Some(_)) => return Err("a target is only for boundary vm or remote".into()),
            (_, None) => {}
        }
        if !self.args.is_empty() && matches!(self.boundary, Boundary::Vm | Boundary::Remote) {
            return Err(format!("script arguments run only on this machine (boundary session, none or sandbox), not {}", self.boundary.as_str()));
        }
        if self.args.iter().any(|x| x.contains('\0')) {
            return Err("a script argument has a NUL byte".into());
        }
        for d in &self.path {
            if !abs_clean(d) {
                return Err(format!("path dir {d:?} is not an absolute clean path"));
            }
            let system_dir = self.boundary == Boundary::Remote && REMOTE_SYSTEM_DIRS.contains(&d.as_str());
            if self.boundary != Boundary::Session && !d.starts_with("/nix/store/") && !system_dir {
                return Err(format!("path dir {d} is not in /nix/store: a pinned environment lists store paths only (boundary {})", self.boundary.as_str()));
            }
        }
        if self.boundary != Boundary::Session && self.path.is_empty() {
            return Err("a pinned environment needs at least one PATH dir: a /nix/store dir or, for a remote job, a system dir of the target".into());
        }
        if let Some(n) = &self.start_on_sign {
            if !node_ok(n) {
                return Err(format!("start_on_sign {n:?} is a plain node id"));
            }
            if let Some(r) = self.runs_on.as_deref().filter(|r| *r != "anywhere" && *r != n) {
                return Err(format!("start_on_sign names node {n}, but the job runs on {r}"));
            }
            if !self.inputs.is_empty() {
                return Err("a job started on signing takes no inputs (nobody is there to type them); leave start_on_sign off and start it with praxis run".into());
            }
        }
        if self.agent && !matches!(self.boundary, Boundary::Session | Boundary::None) {
            return Err(format!("agent (Bobby's ssh agent socket) is only for a job on this machine, boundary session or none, not {}", self.boundary.as_str()));
        }
        for (k, _) in &self.vars {
            // The agent socket comes only through `agent`, never as a plain var.
            if !var_name_ok(k) || k == "PATH" || k == "SSH_AUTH_SOCK" || k.starts_with("PRAXIS_") || k == "BASH_ENV" || k == "ENV" || k.starts_with("LD_") || k.starts_with("DYLD_") {
                return Err(format!("var {k} is not allowed"));
            }
        }
        if let Some(s) = self.secrets.iter().find(|s| !word_ok(s)) {
            return Err(format!("secret item name {s:?} is not a plain name"));
        }
        if let Some(i) = self.inputs.iter().find(|i| !var_name_ok(&i.name)) {
            return Err(format!("input name {:?} must be UPPER_SNAKE", i.name));
        }
        if let Some(m) = self.mounts.iter().find(|m| !abs_clean(&m.path)) {
            return Err(format!("mount {:?} is not an absolute clean path", m.path));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SittingRef {
    pub id: String,
    pub ord: u32,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Job {
    pub id: String,
    /// The declared, stable name (fleet:job-name/1, read from the shared spec; see `name`): versions of one job share it, each run
    /// keeps its own id. Required at queue; empty only on jobs queued before names existed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub title: String,
    pub why: String,
    pub asker: String,
    pub kind: String,
    pub created_at: String,
    /// sha256 of the script bytes (a blob in the journal). None for a `hands` step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_sha256: Option<String>,
    /// For a step that waits on Bobby's hands: what he is to do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hands: Option<String>,
    pub manifest: Manifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sitting: Option<SittingRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
}

fn id_ok(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn valid_id(s: &str) -> bool {
    id_ok(s)
}

impl Job {
    pub fn validate(&self) -> Result<(), String> {
        if !id_ok(&self.id) {
            return Err("job id is 12 lowercase hex".into());
        }
        if self.title.trim().is_empty() || self.why.trim().is_empty() || self.asker.trim().is_empty() {
            return Err("a job has a title, a why and an asker".into());
        }
        if self.asker.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
            return Err("asker is a seat name (letters, digits, - and _)".into());
        }
        // The spec's pattern is checked at queue, against the shared file; a node without that file still
        // runs a signed named job, so here only the structural guard applies.
        if !crate::name::safe(&self.name) {
            return Err("a job name is one word of printable ASCII".into());
        }
        match (&self.script_sha256, &self.hands) {
            (Some(_), None) | (None, Some(_)) => {}
            _ => return Err("a job has exactly one of a script or a hands instruction".into()),
        }
        if self.hands.is_some() && self.manifest.start_on_sign.is_some() {
            return Err("a hands step is Bobby's to resume; it is not started on signing".into());
        }
        self.manifest.validate(&self.kind)
    }

    /// What the signature binds: everything the review shows, the name included. Not the id, time or sitting.
    /// A job with no name digests as it did before names, so signatures on those jobs still hold.
    pub fn digest(&self) -> String {
        let mut v = json!({
            "v": 1,
            "kind": self.kind,
            "title": self.title,
            "why": self.why,
            "asker": self.asker,
            "script_sha256": self.script_sha256,
            "hands": self.hands,
            "manifest": self.manifest,
        });
        if !self.name.is_empty() {
            v["name"] = json!(self.name);
        }
        canonical_digest(&v)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Sitting {
    pub id: String,
    pub title: String,
    pub asker: String,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Waiting,
    AwaitingHands,
    Running,
    Done,
    Failed,
    Retired,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Waiting => "waiting",
            State::AwaitingHands => "awaiting-hands",
            State::Running => "running",
            State::Done => "done",
            State::Failed => "failed",
            State::Retired => "retired",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Run {
    pub id: String,
    pub job: String,
    /// The job's name when it ran, so "the latest run of land/home" is one lookup across versions.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub started_at: String,
    pub ended_at: String,
    pub exit: Option<i32>,
    pub signal: Option<i32>,
    pub spawn_error: Option<String>,
    pub boundary_used: Boundary,
    pub env_digest: String,
    /// sha256 of the log blob (NDJSON lines of {stream,line}).
    pub output_digest: String,
    pub output_bytes: u64,
    pub approval: Option<String>,
    /// Never empty: says what happened even when the job printed nothing.
    pub summary: String,
    /// A dry run (`PRAXIS_MODE=dry`): it changed nothing, used no signature and moved no job state.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry: bool,
    /// Who started it (or tried to), as the OS told praxis at the start. None on runs recorded before this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_by: Option<Starter>,
}

/// Who started a run: the real uid of the `praxis run` (or `resume`) process, and its controlling terminal, None
/// when it has none. Read from the OS at the start, never from an argument or the environment.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Starter {
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
    /// Set only by `praxis serve-starts`, to this node's id: the start is that node's serve pass. A rule written
    /// for a hands-on start never matches it, and a serve rule matches nothing else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve: Option<String>,
}

impl Starter {
    pub fn describe(&self) -> String {
        let who = match &self.terminal {
            Some(t) => format!("uid {} at terminal {t}", self.uid),
            None => format!("uid {} with no terminal", self.uid),
        };
        match &self.serve {
            Some(n) => format!("serve-starts on {n}, {who}"),
            None => who,
        }
    }
}

impl Run {
    pub fn succeeded(&self) -> bool {
        self.exit == Some(0) && self.spawn_error.is_none()
    }

    /// A run praxis recorded to say "I refused to start this" (no approval, replay, wrong digest...):
    /// a fact for the record, not an execution, so it is never reported to the asker as a failed run.
    pub fn is_refusal(&self) -> bool {
        self.exit.is_none() && self.signal.is_none() && self.spawn_error.is_none() && self.summary.starts_with("refused:")
    }

    /// How the run ended: stopped (praxis was asked to stop it), killed (a timeout or a signal), stale (its
    /// process went away without recording an end; `ops::mark_stale`), else done, whatever its exit code.
    pub fn end_state(&self) -> RunState {
        if self.summary.starts_with("stale:") {
            RunState::Stale
        } else if self.summary.starts_with("interrupted:") {
            RunState::Stopped
        } else if self.signal.is_some() || self.summary.starts_with("timed out") {
            RunState::Killed
        } else {
            RunState::Done
        }
    }
}

/// A run's state: live, or how it ended (`Run::end_state`).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RunState {
    Running,
    Done,
    Stopped,
    Killed,
    Stale,
}

impl RunState {
    pub fn as_str(self) -> &'static str {
        match self {
            RunState::Running => "running",
            RunState::Done => "done",
            RunState::Stopped => "stopped",
            RunState::Killed => "killed",
            RunState::Stale => "stale",
        }
    }
}

/// The registration of a run as it starts: what, who, where, and which process and log to look at. Its end is
/// the `Run` recorded under the same id.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct RunStart {
    pub id: String,
    pub job: String,
    #[serde(default)]
    pub name: String,
    /// The command that started it, input values blanked.
    pub command: String,
    /// Who started it: the seat (CHITIN_TITLE), else the login user.
    pub owner: String,
    pub dry: bool,
    /// The node it runs on, and the boundary it runs in there.
    pub node: String,
    pub boundary: Boundary,
    /// The process running it: the detached `praxis __run`, or a foreground `praxis run`.
    pub pid: u32,
    /// Its log file while it runs; empty for a foreground run, whose output goes to the caller.
    #[serde(default)]
    pub log: String,
    pub started_at: String,
}

/// A fleet-decisions script that became a job (`praxis import-fleet-run DIR --declared`): which job, the file it
/// was read from, and its digest then. The file is retired after the job's first real run (`import::retire_scripts`).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ScriptImport {
    pub job: String,
    /// The script's absolute path at import.
    pub from: String,
    pub script_sha256: String,
}

/// An imported script moved into `retired/` beside it, after `run`, the first real successful run of `job`.
/// Never deleted: `to` is where it is now.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ScriptRetirement {
    pub run: String,
    pub job: String,
    pub from: String,
    pub to: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn manifest() -> Manifest {
        Manifest {
            boundary: Boundary::None,
            reason: None,
            flake: None,
            path: vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tools/bin".into()],
            vars: BTreeMap::new(),
            network: true,
            mounts: vec![],
            secrets: vec![],
            inputs: vec![],
            effect: "claims the issue".into(),
            undo: Some("release the claim".into()),
            undo_script_sha256: None,
            timeout_secs: 60,
            target: None,
            requires: None,
            data: None,
            runs_on: None,
            dry_mode: false,
            args: vec![],
            agent: false,
            start_on_sign: None,
        }
    }

    #[test]
    fn a_dry_mode_is_signed_and_a_job_without_one_digests_as_before() {
        let mk = |m: Manifest| Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "a".into(), kind: "claim".into(), created_at: "x".into(), script_sha256: Some("aa".into()), hands: None, manifest: m, sitting: None, supersedes: None, name: "claim/test".into() };
        let before = canonical_digest(&json!({ "v": 1, "kind": "claim", "title": "t", "why": "w", "asker": "a", "script_sha256": "aa", "hands": null, "manifest": manifest(), "name": "claim/test" }));
        assert_eq!(mk(manifest()).digest(), before, "signatures on jobs queued before dry mode still hold");
        assert!(!serde_json::to_string(&manifest()).unwrap().contains("dry_mode"));
        let mut dry = manifest();
        dry.dry_mode = true;
        assert_ne!(mk(dry).digest(), before, "declaring a dry mode is part of what is signed");
        assert!(!serde_json::to_string(&manifest()).unwrap().contains("args"), "a job without arguments digests as before");
        let mut with_args = manifest();
        with_args.args = vec!["--fast".into()];
        let mut other_args = manifest();
        other_args.args = vec!["--slow".into()];
        assert!(mk(with_args.clone()).digest() != before && mk(with_args).digest() != mk(other_args).digest(), "the arguments are signed");
        assert_eq!((Mode::parse("dry"), Mode::parse("apply"), Mode::parse("x")), (Some(Mode::Dry), Some(Mode::Apply), None));
    }

    #[test]
    fn a_seat_has_no_deadline_and_other_kinds_must() {
        let mut m = manifest();
        m.boundary = Boundary::None;
        m.timeout_secs = 0;
        assert_eq!(m.validate(SEAT_KIND), Ok(()), "a seat stands until stopped");
        assert_eq!(m.validate("claim"), Err("timeout_secs is 1..86400".into()), "any other kind keeps its deadline");
        m.timeout_secs = 600;
        assert_eq!(m.validate(SEAT_KIND), Err("a seat stands until stopped: timeout_secs is 0".into()));
        assert_eq!(default_boundary(SEAT_KIND), Some(Boundary::None));
    }

    #[test]
    fn a_run_ends_done_stopped_killed_or_stale() {
        let run = |exit: Option<i32>, signal: Option<i32>, summary: &str| Run { id: "r".into(), job: "j".into(), name: String::new(), started_at: "a".into(), ended_at: "b".into(), exit, signal, spawn_error: None, boundary_used: Boundary::None, env_digest: String::new(), output_digest: String::new(), output_bytes: 0, approval: None, summary: summary.into(), dry: false, started_by: None };
        assert_eq!(run(Some(0), None, "exit 0; 1 lines of output").end_state(), RunState::Done);
        assert_eq!(run(Some(2), None, "exit 2; 1 lines of output").end_state(), RunState::Done, "a failure still ended on its own");
        assert_eq!(run(None, Some(9), "interrupted: praxis got SIGTERM and killed the job; 0 lines of output").end_state(), RunState::Stopped);
        assert_eq!(run(None, Some(9), "timed out after 1s and was killed; 0 lines of output").end_state(), RunState::Killed);
        assert_eq!(run(None, Some(15), "killed by signal 15").end_state(), RunState::Killed);
        assert_eq!(run(None, None, "stale: its process (pid 7) is gone and never recorded an end").end_state(), RunState::Stale);
        assert_eq!(RunState::Stale.as_str(), "stale");
    }

    #[test]
    fn using_bobbys_agent_is_signed_and_only_for_a_local_job() {
        let mk = |m: Manifest| Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "a".into(), kind: "claim".into(), created_at: "x".into(), script_sha256: Some("aa".into()), hands: None, manifest: m, sitting: None, supersedes: None, name: "claim/test".into() };
        let base = mk(manifest());
        assert!(!serde_json::to_string(&manifest()).unwrap().contains("agent"), "off, it is left out, so jobs signed before it digest as they did");
        let mut with = manifest();
        with.agent = true;
        assert!(with.validate("claim").is_ok());
        assert_ne!(mk(with.clone()).digest(), base.digest(), "a signature for a job without the agent does not cover one with it");
        let mut session = with.clone();
        session.boundary = Boundary::Session;
        session.reason = Some("needs his session".into());
        assert!(session.validate("claim").is_ok());
        let mut sandboxed = with.clone();
        sandboxed.boundary = Boundary::Sandbox;
        assert!(sandboxed.validate("claim").unwrap_err().contains("agent"));
        let mut far = with.clone();
        far.boundary = Boundary::Remote;
        far.target = Some("host".into());
        assert!(far.validate("claim").unwrap_err().contains("agent"), "a socket path means nothing on another machine");
        let mut by_var = manifest();
        by_var.vars.insert("SSH_AUTH_SOCK".into(), "/tmp/agent.sock".into());
        assert!(by_var.validate("claim").is_err(), "the socket comes only through the signed `agent`, never as a var");
        let old: Manifest = serde_json::from_value(serde_json::to_value(manifest()).unwrap()).unwrap();
        assert!(!old.agent, "a manifest from before reads as off");
    }

    #[test]
    fn runs_on_is_signed_and_must_be_a_plain_node() {
        let mk = |m: Manifest| Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "a".into(), kind: "claim".into(), created_at: "x".into(), script_sha256: Some("aa".into()), hands: None, manifest: m, sitting: None, supersedes: None, name: "claim/test".into() };
        let base = mk(manifest()).digest();
        let mut on = manifest();
        on.runs_on = Some("orthrus".into());
        assert!(on.validate("claim").is_ok());
        assert_ne!(mk(on.clone()).digest(), base, "placing a job is part of what is signed");
        let mut anywhere = on.clone();
        anywhere.runs_on = Some("anywhere".into());
        assert!(anywhere.validate("claim").is_ok());
        assert_ne!(mk(anywhere).digest(), mk(on.clone()).digest(), "orthrus -> anywhere is a looser placement and a new signature");
        for bad in ["-oProxyCommand=x", "a b", "", "x;y", "$(x)"] {
            let mut m = manifest();
            m.runs_on = Some(bad.into());
            assert!(m.validate("claim").is_err(), "{bad:?}");
        }
        assert_eq!(mk(manifest()).digest(), base);
    }

    #[test]
    fn starting_on_signing_is_signed_and_only_for_a_plain_script_job_on_its_node() {
        let mk = |m: Manifest| Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "a".into(), kind: "claim".into(), created_at: "x".into(), script_sha256: Some("aa".into()), hands: None, manifest: m, sitting: None, supersedes: None, name: "claim/test".into() };
        let base = mk(manifest()).digest();
        assert!(!serde_json::to_string(&manifest()).unwrap().contains("start_on_sign"), "unset, it is left out, so jobs signed before it digest as they did");
        let mut on = manifest();
        on.start_on_sign = Some("phobos".into());
        assert!(on.validate("claim").is_ok());
        assert_ne!(mk(on.clone()).digest(), base, "a signature for a hands-on start does not cover a start on signing");
        let mut placed = on.clone();
        placed.runs_on = Some("phobos".into());
        assert!(placed.validate("claim").is_ok());
        placed.runs_on = Some("anywhere".into());
        assert!(placed.validate("claim").is_ok());
        placed.runs_on = Some("orthrus".into());
        assert!(placed.validate("claim").unwrap_err().contains("runs on orthrus"), "the serve pass of one node never starts a job placed on another");
        let mut typed = on.clone();
        typed.inputs = vec![InputSpec { name: "CODE".into(), kind: InputKind::Digits }];
        assert!(typed.validate("claim").unwrap_err().contains("no inputs"), "nobody is there to type an input");
        for bad in ["-oProxyCommand=x", "a b", "", "x;y", "$(x)", "me@phobos", "phobos as uid 0"] {
            let mut m = manifest();
            m.start_on_sign = Some(bad.into());
            assert!(m.validate("claim").is_err(), "{bad:?}");
        }
        let mut hands = mk(on);
        hands.script_sha256 = None;
        hands.hands = Some("plug it in".into());
        assert!(hands.validate().unwrap_err().contains("hands step"));
    }

    #[test]
    fn requires_and_data_are_inside_the_digest_and_validated() {
        let mk = |m: Manifest| Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "a".into(), kind: "claim".into(), created_at: "x".into(), script_sha256: Some("aa".into()), hands: None, manifest: m, sitting: None, supersedes: None, name: "claim/test".into() };
        let base = mk(manifest());
        let mut with = manifest();
        with.requires = Some(Requires { os: Some("macos".into()), arch: Some("aarch64".into()), min_mem_gb: Some(16), gui_session: true, capabilities: vec!["signing".into()], max_cost: 0, work: vec![] });
        assert!(with.validate("claim").is_ok());
        assert_ne!(mk(with.clone()).digest(), base.digest(), "adding a requirement changes what is signed");
        let mut looser = with.clone();
        looser.requires.as_mut().unwrap().gui_session = false;
        assert_ne!(mk(looser).digest(), mk(with.clone()).digest(), "dropping one does too");
        let mut heavy = with.clone();
        heavy.requires.as_mut().unwrap().work = vec!["nix".into()];
        assert!(heavy.validate("claim").is_ok());
        assert_ne!(mk(heavy).digest(), mk(with.clone()).digest(), "declared work is signed");
        let mut data = manifest();
        data.data = Some(DataEstimate { inputs_bytes: Some(10), outputs_bytes: None });
        assert_ne!(mk(data).digest(), base.digest());
        assert_eq!(mk(manifest()).digest(), base.digest(), "a manifest without them hashes as before");
        for bad in [Requires { os: Some("windows".into()), ..Default::default() }, Requires { arch: Some("arm".into()), ..Default::default() }, Requires { min_mem_gb: Some(0), ..Default::default() }, Requires { capabilities: vec!["a b".into()], ..Default::default() }, Requires { work: vec!["mining".into()], ..Default::default() }] {
            let mut m = manifest();
            m.requires = Some(bad.clone());
            assert!(m.validate("claim").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn vm_and_remote_need_a_plain_target_and_local_boundaries_refuse_one() {
        let mut m = manifest();
        m.boundary = Boundary::Vm;
        assert!(m.validate("untrusted").unwrap_err().contains("needs a target"));
        for bad in ["-oProxyCommand=x", "a b", "h;rm", "$(x)", ""] {
            m.target = Some(bad.into());
            assert!(m.validate("untrusted").is_err(), "{bad:?}");
        }
        m.target = Some("praxis-sandbox".into());
        assert!(m.validate("untrusted").is_ok());
        m.boundary = Boundary::Remote;
        m.target = Some("me@exe-host.example".into());
        assert!(m.validate("untrusted").is_ok());
        // A Planar box has no Nix: a remote job may name the box's own system dirs, and only those.
        m.target = Some("me@box.example".into());
        m.path = vec!["/usr/local/bin".into(), "/usr/bin".into(), "/bin".into()];
        assert!(m.validate("build").is_ok(), "{:?}", m.validate("build"));
        for bad in ["/home/bobby/bin", "/usr/local/bin/../../tmp", "/opt/bin", "/tmp"] {
            m.path = vec![bad.into()];
            assert!(m.validate("build").is_err(), "{bad:?}");
        }
        m.boundary = Boundary::Vm;
        m.path = vec!["/usr/bin".into()];
        assert!(m.validate("build").unwrap_err().contains("not in /nix/store"), "vm keeps store paths only");
        let mut local = manifest();
        local.target = Some("somewhere".into());
        assert!(local.validate("claim").unwrap_err().contains("only for boundary vm or remote"));
    }

    #[test]
    fn boundary_order_is_loosest_first() {
        assert!(Boundary::Session < Boundary::None && Boundary::None < Boundary::Sandbox && Boundary::Sandbox < Boundary::Vm && Boundary::Vm < Boundary::Remote);
    }

    #[test]
    fn looser_than_default_needs_a_reason() {
        let mut m = manifest();
        assert!(m.validate("claim").is_ok());
        assert!(m.validate("repo-op").unwrap_err().contains("looser"), "none is looser than sandbox");
        m.reason = Some("needs the real ssh agent".into());
        assert!(m.validate("repo-op").is_ok());
        m.boundary = Boundary::Vm;
        m.reason = None;
        m.target = Some("praxis-sandbox".into()); // vm needs a target since slice f; the ordering is unchanged
        assert!(m.validate("repo-op").is_ok(), "tighter than default needs no reason");
    }

    #[test]
    fn session_needs_a_reason_and_may_have_no_pinned_path() {
        let mut m = manifest();
        m.boundary = Boundary::Session;
        m.path.clear();
        assert!(m.validate("legacy-script").unwrap_err().contains("reason"));
        m.reason = Some("imported".into());
        assert!(m.validate("legacy-script").is_ok());
    }

    #[test]
    fn pinned_boundaries_list_store_paths_only() {
        let mut m = manifest();
        m.path = vec!["/usr/bin".into()];
        assert!(m.validate("claim").unwrap_err().contains("/nix/store"));
        m.path = vec!["/nix/store/x/../../usr/bin".into()];
        assert!(m.validate("claim").is_err());
        m.path.clear();
        assert!(m.validate("claim").is_err());
    }

    #[test]
    fn effect_and_undo_are_required_and_vars_are_closed() {
        let mut m = manifest();
        m.undo = None;
        assert!(m.validate("claim").unwrap_err().contains("undo"));
        let mut m = manifest();
        m.effect = " ".into();
        assert!(m.validate("claim").is_err());
        for bad in ["PATH", "PRAXIS_X", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "lower", "BASH_ENV"] {
            let mut m = manifest();
            m.vars.insert(bad.into(), "x".into());
            assert!(m.validate("claim").is_err(), "{bad}");
        }
    }

    #[test]
    fn digest_binds_script_and_containment_but_not_id() {
        let j = Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "seat-a".into(), kind: "claim".into(), created_at: "x".into(), script_sha256: Some("aa".into()), hands: None, manifest: manifest(), sitting: None, supersedes: None, name: "claim/test".into() };
        assert!(j.validate().is_ok());
        let d = j.digest();
        let mut other_id = j.clone();
        other_id.id = "ba9876543210".into();
        other_id.created_at = "y".into();
        assert_eq!(other_id.digest(), d);
        let mut script = j.clone();
        script.script_sha256 = Some("bb".into());
        assert_ne!(script.digest(), d);
        let mut looser = j.clone();
        looser.manifest.boundary = Boundary::Session;
        assert_ne!(looser.digest(), d);
        let mut net = j.clone();
        net.manifest.network = false;
        assert_ne!(net.digest(), d);
    }

    #[test]
    fn the_name_is_signed_and_an_unnamed_job_digests_as_before() {
        let mut j = Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "seat-a".into(), kind: "claim".into(), created_at: "x".into(), script_sha256: Some("aa".into()), hands: None, manifest: manifest(), sitting: None, supersedes: None, name: String::new() };
        let before_names = canonical_digest(&json!({ "v": 1, "kind": j.kind, "title": j.title, "why": j.why, "asker": j.asker, "script_sha256": j.script_sha256, "hands": j.hands, "manifest": j.manifest }));
        assert_eq!(j.digest(), before_names, "signatures on jobs queued before names still hold");
        assert!(j.validate().is_ok(), "an old unnamed job still loads and runs");
        j.name = "land/home".into();
        assert!(j.validate().is_ok());
        assert_ne!(j.digest(), before_names);
        let mut renamed = j.clone();
        renamed.name = "land/chitin".into();
        assert_ne!(renamed.digest(), j.digest(), "renaming is a new signature");
        j.name = "Land Home".into();
        assert!(j.validate().is_err());
        let old: Job = serde_json::from_value(json!({ "id": "0123456789ab", "title": "t", "why": "w", "asker": "a", "kind": "claim", "created_at": "x", "script_sha256": "aa", "manifest": manifest() })).unwrap();
        assert_eq!(old.name, "", "journal events from before names load");
    }

    #[test]
    fn a_job_is_a_script_xor_hands() {
        let mut j = Job { id: "0123456789ab".into(), title: "t".into(), why: "w".into(), asker: "a".into(), kind: "claim".into(), created_at: "x".into(), script_sha256: None, hands: None, manifest: manifest(), sitting: None, supersedes: None, name: "claim/test".into() };
        assert!(j.validate().is_err());
        j.hands = Some("approve on keeper".into());
        assert!(j.validate().is_ok());
        j.script_sha256 = Some("aa".into());
        assert!(j.validate().is_err());
    }

    #[test]
    fn inputs_are_typed() {
        let w = InputSpec { name: "CLIENT_ID".into(), kind: InputKind::Word };
        assert!(w.check("abc-DEF_12").is_ok());
        assert!(w.check("a b").is_err());
        assert!(w.check("a;rm -rf /").is_err());
        assert!(w.check("").is_err());
        let t = InputSpec { name: "T".into(), kind: InputKind::Text };
        assert!(t.check("fine (really)").is_ok());
        assert!(t.check("line\nbreak").is_err());
    }
}
