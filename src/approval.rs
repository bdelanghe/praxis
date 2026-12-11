//! Binding a chitin approval to a job. `praxis queue` asks chitin to put an intent in front of Bobby
//! whose text carries `praxis-job: <id>` and `praxis-digest: sha256:<hex>`. When he signs it (Touch ID),
//! chitin keeps it as a job file. `praxis run` finds that signed text, recomputes the digest from the
//! stored job, and refuses on any mismatch (break-glass 2026-11-07: "the approved text must carry the
//! digest, and praxis refuses a mismatch"). Single use is praxis's own ledger (`Journal::consume`).
use crate::clock;
use crate::journal::Journal;
use crate::model::{Job, Mode, Starter};
use serde_json::Value;
use std::fmt;
use std::path::Path;

/// Who may start a run on an approval, as the signed text names it. `praxis queue` writes one of two, from the
/// job's own signed `start_on_sign` field, never from whoever starts it later:
/// - `uid 501 at a terminal`: Bobby's own hands-on start. A start matches when it runs as that uid, is not a serve
///   pass, and has a controlling terminal. The uid is the OS's; the terminal is a fact about the process that any
///   process of that uid can arrange (a pty), so it marks a hands-on start, it does not prove one. (`uid 501`, with
///   no terminal, can be signed by hand for a node's own account.)
/// - `serve-starts on phobos as uid 501`: he signs on his phone and nobody is at a terminal, so the `praxis
///   serve-starts` pass on that node, as that uid, starts it once his signature is there. The pass is a verb, not a
///   credential: any process of the uid can run it, and all it can do is start, on that node, what he signed to be
///   started that way. It never uses an approval written for a hands-on start, and a hands-on start never uses it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum StartRule {
    Uid { uid: u32, terminal: bool },
    Serve { node: String, uid: u32 },
}

/// The verb named in a serve start line.
pub const SERVE_STARTS: &str = "serve-starts";

fn parse_uid(u: &str) -> Option<u32> {
    if u.is_empty() || !u.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    u.parse::<u32>().ok()
}

impl StartRule {
    /// The start line `praxis queue` writes for this job: this account, and either a terminal or the job's
    /// signed serve node.
    pub fn for_job(job: &Job) -> StartRule {
        match &job.manifest.start_on_sign {
            Some(node) => StartRule::Serve { node: node.clone(), uid: own_uid() },
            None => StartRule::Uid { uid: own_uid(), terminal: true },
        }
    }
    pub fn line(&self) -> String {
        match self {
            StartRule::Uid { uid, terminal } => format!("uid {uid}{}", if *terminal { " at a terminal" } else { "" }),
            StartRule::Serve { node, uid } => format!("{SERVE_STARTS} on {node} as uid {uid}"),
        }
    }
    pub fn parse(s: &str) -> Option<StartRule> {
        if let Some(rest) = s.strip_prefix(SERVE_STARTS).and_then(|r| r.strip_prefix(" on ")) {
            let (node, uid) = rest.split_once(" as uid ")?;
            if !crate::model::node_ok(node) {
                return None;
            }
            return Some(StartRule::Serve { node: node.to_string(), uid: parse_uid(uid)? });
        }
        let (uid, terminal) = match s.strip_suffix(" at a terminal") {
            Some(u) => (u, true),
            None => (s, false),
        };
        Some(StartRule::Uid { uid: parse_uid(uid.strip_prefix("uid ")?)?, terminal })
    }
    pub fn allows(&self, s: &Starter) -> bool {
        match self {
            StartRule::Uid { uid, terminal } => s.serve.is_none() && s.uid == *uid && (!*terminal || s.terminal.is_some()),
            StartRule::Serve { node, uid } => s.uid == *uid && s.serve.as_deref() == Some(node.as_str()),
        }
    }
}

/// Where the https sign page is, so Bobby can sign from his iPhone (`fleet-run://` and `praxis://` do not open
/// there). Set per machine; there is no default host.
pub const SIGN_URL_BASE_ENV: &str = "PRAXIS_SIGN_URL_BASE";

/// The https link to the sign page for this job: the configured base plus the job id and its digest, nothing
/// else (no secret, no name, no title). The base must be a plain https address with no user, password or fragment.
pub fn sign_url(base: &str, job: &Job) -> Result<String, String> {
    let bad = |why: &str| Err(format!("{SIGN_URL_BASE_ENV} {base:?} {why}"));
    let Some(rest) = base.strip_prefix("https://") else { return bad("is not an https address") };
    let host = rest.split(&['/', '?'][..]).next().unwrap_or("");
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')) {
        return bad("does not name a plain host (no user or password)");
    }
    if base.chars().any(|c| c.is_whitespace() || c.is_control() || c == '#') {
        return bad("has a space, a control character or a fragment");
    }
    let sep = match rest.find('?') {
        None => "?",
        Some(_) if base.ends_with('?') || base.ends_with('&') => "",
        Some(_) => "&",
    };
    Ok(format!("{base}{sep}job={}&digest=sha256:{}", job.id, job.digest()))
}

/// The sign link from this machine's `PRAXIS_SIGN_URL_BASE`; None when it is not set.
pub fn sign_url_here(job: &Job) -> Option<Result<String, String>> {
    std::env::var(SIGN_URL_BASE_ENV).ok().filter(|b| !b.is_empty()).map(|b| sign_url(&b, job))
}

// Plain libc calls, declared here rather than pulling in a crate (as run.rs does). uid_t is 32 bits on macOS and Linux.
extern "C" {
    fn getuid() -> u32;
    fn ttyname(fd: i32) -> *const std::os::raw::c_char;
}

/// The real uid of this process.
pub fn own_uid() -> u32 {
    // SAFETY: getuid(2) takes nothing and always succeeds.
    unsafe { getuid() }
}

/// Who is starting this run, as the OS says: the real uid, and the controlling terminal if there is one (opening
/// /dev/tty works only for a process that has one). Its name comes from the first standard stream on it.
pub fn this_start() -> Starter {
    use std::os::unix::io::AsRawFd;
    let terminal = std::fs::OpenOptions::new().read(true).open("/dev/tty").ok().map(|tty| {
        [0, 1, 2, tty.as_raw_fd()]
            .iter()
            .find_map(|fd| {
                // SAFETY: ttyname(3) reads a valid fd number; the result is copied out before the next call.
                let p = unsafe { ttyname(*fd) };
                if p.is_null() {
                    return None;
                }
                let name = unsafe { std::ffi::CStr::from_ptr(p) };
                Some(name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "/dev/tty".into())
    });
    Starter { uid: own_uid(), terminal, serve: None }
}

/// How long after signing a run may start.
pub const TTL_SECS: u64 = 600;

/// How far ahead of this machine's clock a signing time may be. chitin and praxis run on the same machine, so
/// anything beyond a small slip is a wrong clock or a made-up time, and neither should widen the window.
pub const SKEW_SECS: u64 = 60;

/// The text the intent carries. Short, plain, one fact per line: Bobby reads it on the sign page.
/// The name line is there so chitin's job record (which keeps this text) carries the job's name; the name is
/// pattern-checked, so it cannot add a line, and it is inside the digest, so the signature binds it.
/// The start line names who may use the approval: this account, from a terminal, or this account's serve pass on
/// the job's signed `start_on_sign` node (see `StartRule`). The sign line, when this machine has a sign page, is
/// the https link to it; it carries only the id and digest already in the text, and nothing reads it back.
pub fn intent_text(job: &Job) -> String {
    intent_text_for(job, Mode::Apply)
}

/// The signed text for one mode. `praxis-mode: apply` lets the job do its effect; `praxis-mode: dry` lets it
/// only run dry. The mode is its own line, ahead of the title, so a title cannot supply it.
pub fn intent_text_for(job: &Job, mode: Mode) -> String {
    intent_text_with(job, mode, sign_url_here(job).and_then(Result::ok).as_deref())
}

pub fn intent_text_with(job: &Job, mode: Mode, sign_url: Option<&str>) -> String {
    let name = if job.name.is_empty() { String::new() } else { format!("\npraxis-name: {}", job.name) };
    // Not cut to a length like the title: a cut link is a broken one. A control character still cannot add a line.
    let sign = sign_url.map(|u| format!("\npraxis-sign: {}", u.chars().filter(|c| !c.is_control()).collect::<String>())).unwrap_or_default();
    let start = StartRule::for_job(job).line();
    format!("praxis-job: {}\npraxis-digest: sha256:{}\npraxis-mode: {}\npraxis-boundary: {}\npraxis-start: {start}{name}{sign}\npraxis: {}", job.id, job.digest(), mode.as_str(), job.manifest.boundary.as_str(), one_line(&job.title))
}

/// Does what Bobby signed cover this mode? An apply needs `praxis-mode: apply`; a dry run is covered by either,
/// since it is the smaller thing. Text with no mode line was signed before modes existed and covers neither.
pub fn mode_ok(intent: &Intent, want: Mode) -> Result<(), Refusal> {
    let signed = field(&intent.text, "praxis-mode").and_then(Mode::parse);
    match (signed, want) {
        (Some(Mode::Apply), _) | (Some(Mode::Dry), Mode::Dry) => Ok(()),
        (s, w) => Err(Refusal::WrongMode { signed: s.map_or("no mode", Mode::as_str).to_string(), want: w }),
    }
}

fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(120).collect()
}

/// The only title whose approval runs a job: praxis queues every intent as this title (src/chitin.rs).
pub const APPROVER: &str = "bobby";
/// The verifiers chitin names when a person signed (chitin src/pending.ts writeJob): a declared signer
/// executable (Touch ID on the Mac) or a passkey. Any other value, or none, is not a person's signature.
pub const VERIFIERS: &[&str] = &["external-signer", "webauthn"];

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Intent {
    pub id: String,
    pub text: String,
    pub signed_at: u64,
    /// The title the intent was signed as (the record's `as`).
    pub signer: String,
    pub verifier: String,
    pub closed: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Nothing signed for this job.
    NoApproval,
    /// The signed text names another job.
    WrongJob,
    /// The signed text carries no digest line.
    MissingDigest,
    /// The job changed since it was signed.
    Mismatch { signed: String, now: String },
    Expired { signed_at: u64, now: u64 },
    /// The signing time is ahead of this machine's clock.
    NotYetSigned { signed_at: u64, now: u64 },
    Replay,
    Closed,
    /// The signed mode does not cover this run (an apply on a dry signature).
    WrongMode { signed: String, want: Mode },
    /// Signed as another title, or by no verifier praxis accepts.
    NotThePerson { signer: String, verifier: String },
    /// The signed text does not say who may start the run.
    Unbound,
    /// This start is not the one the signed text names.
    WrongStarter { named: String, got: String },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NoApproval => write!(f, "NOT-APPROVED: nothing signed for this job; approve it first"),
            Refusal::WrongJob => write!(f, "BIND-JOB: the signed text names a different job"),
            Refusal::MissingDigest => write!(f, "BIND-DIGEST: the signed text carries no praxis-digest"),
            Refusal::Mismatch { signed, now } => write!(f, "BIND-DIGEST: the job changed since it was signed (signed sha256:{signed}, now sha256:{now}); review and sign again"),
            Refusal::Expired { signed_at, now } => write!(f, "EXPIRED: signed {}s ago, the window is {}s", now.saturating_sub(*signed_at), TTL_SECS),
            Refusal::NotYetSigned { signed_at, now } => write!(f, "FUTURE: the signature is dated {}s ahead of this machine's clock; check the clock and sign again", signed_at.saturating_sub(*now)),
            Refusal::Replay => write!(f, "REPLAY: this approval was already used"),
            Refusal::Closed => write!(f, "CLOSED: the approval was closed"),
            Refusal::WrongMode { signed, want } => write!(f, "MODE: the signature covers {signed}, and this is {} run; sign it for apply", if *want == Mode::Apply { "an apply" } else { "a dry" }),
            Refusal::NotThePerson { signer, verifier } => write!(f, "NOT-THE-PERSON: signed as {signer:?} by {verifier:?}; only {APPROVER} signing with {} counts", VERIFIERS.join(" or ")),
            Refusal::Unbound => write!(f, "START: the signed text does not say who may start the run (no praxis-start line); queue it again and sign the new text"),
            Refusal::WrongStarter { named, got } => write!(f, "START: the approval is for a start by {named}; this start is {got}, so it is not used"),
        }
    }
}
impl std::error::Error for Refusal {}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(": ")).map(str::trim)
}

/// Is `intent` a valid, unused approval for `job` right now?
pub fn verify(job: &Job, intent: &Intent, now: u64, consumed: bool) -> Result<(), Refusal> {
    if field(&intent.text, "praxis-job") != Some(job.id.as_str()) {
        return Err(Refusal::WrongJob);
    }
    if intent.signer != APPROVER || !VERIFIERS.contains(&intent.verifier.as_str()) {
        return Err(Refusal::NotThePerson { signer: intent.signer.clone(), verifier: intent.verifier.clone() });
    }
    let signed = field(&intent.text, "praxis-digest").and_then(|d| d.strip_prefix("sha256:")).ok_or(Refusal::MissingDigest)?;
    let current = job.digest();
    if signed != current {
        return Err(Refusal::Mismatch { signed: signed.to_string(), now: current });
    }
    if intent.closed {
        return Err(Refusal::Closed);
    }
    if intent.signed_at > now + SKEW_SECS {
        return Err(Refusal::NotYetSigned { signed_at: intent.signed_at, now });
    }
    if now > intent.signed_at + TTL_SECS {
        return Err(Refusal::Expired { signed_at: intent.signed_at, now });
    }
    if consumed {
        return Err(Refusal::Replay);
    }
    Ok(())
}

/// Is this start the one the signed text names? Checked before anything is used up, so a wrong start leaves the
/// approval for the right one.
pub fn verify_start(intent: &Intent, starter: &Starter) -> Result<(), Refusal> {
    let rule = field(&intent.text, "praxis-start").and_then(StartRule::parse).ok_or(Refusal::Unbound)?;
    if rule.allows(starter) {
        Ok(())
    } else {
        Err(Refusal::WrongStarter { named: rule.line(), got: starter.describe() })
    }
}

/// Reads chitin's signed intents (`$STATE/chitin/jobs/<id>.json`, src/pending.ts `JobRecord`) that name this job,
/// newest first. A file that does not parse is skipped, never trusted.
pub fn find_intents(chitin_jobs_dir: &Path, job_id: &str) -> Vec<Intent> {
    let Ok(rd) = std::fs::read_dir(chitin_jobs_dir) else { return vec![] };
    let mut v: Vec<Intent> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json") && e.file_type().map_or(false, |t| t.is_file()))
        .filter_map(|e| {
            let j: Value = serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok()?;
            let text = j.get("text")?.as_str()?.to_string();
            field(&text, "praxis-job").filter(|id| *id == job_id)?;
            let signed = j.get("signed")?;
            Some(Intent {
                id: j.get("id")?.as_str()?.to_string(),
                signed_at: clock::parse_iso(signed.get("at")?.as_str()?)?,
                signer: j.get("as").and_then(Value::as_str).unwrap_or("").to_string(),
                verifier: signed.get("verifier").and_then(Value::as_str).unwrap_or("unknown").to_string(),
                closed: j.get("closed").map_or(false, |c| !c.is_null()),
                text,
            })
        })
        .collect();
    v.sort_by(|a, b| b.signed_at.cmp(&a.signed_at).then(a.id.cmp(&b.id)));
    v
}

/// The approval a run would use, without using it up. Err is the newest intent's refusal.
pub fn pick(job: &Job, intents: &[Intent], journal: &Journal, starter: &Starter, now: u64, mode: Mode) -> Result<Intent, Refusal> {
    let mut first_err = None;
    for i in intents {
        match verify(job, i, now, journal.is_consumed(&i.id)).and_then(|_| mode_ok(i, mode)).and_then(|()| verify_start(i, starter)) {
            Ok(()) => return Ok(i.clone()),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    Err(first_err.unwrap_or(Refusal::NoApproval))
}

/// Picks the approval a run will use and consumes it. Err is the newest intent's refusal, so the message
/// says why the most recent signing did not work.
pub fn authorize(job: &Job, intents: &[Intent], journal: &Journal, starter: &Starter, now: u64, mode: Mode) -> Result<Intent, Refusal> {
    let mut first_err = None;
    for i in intents {
        match verify(job, i, now, journal.is_consumed(&i.id)).and_then(|_| mode_ok(i, mode)).and_then(|()| verify_start(i, starter)) {
            Ok(()) => match journal.consume(&i.id) {
                Ok(true) => return Ok(i.clone()),
                _ => {
                    first_err.get_or_insert(Refusal::Replay);
                }
            },
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    Err(first_err.unwrap_or(Refusal::NoApproval))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::tests::job;
    use std::fs;

    fn signed(j: &Job, id: &str, at: u64) -> Intent {
        Intent { id: id.into(), text: intent_text(j), signed_at: at, signer: APPROVER.into(), verifier: "external-signer".into(), closed: false }
    }

    #[test]
    fn a_matching_fresh_unused_approval_passes() {
        let j = job("0123456789ab", "t", None, false);
        assert_eq!(verify(&j, &signed(&j, "i1", 1000), 1100, false), Ok(()));
    }

    #[test]
    fn only_the_approver_signing_with_a_known_verifier_counts() {
        let j = job("0123456789ab", "t", None, false);
        let ok = signed(&j, "i1", 1000);
        let mut passkey = ok.clone();
        passkey.verifier = "webauthn".into();
        assert_eq!(verify(&j, &passkey, 1100, false), Ok(()));
        for (signer, verifier) in [("seat-a", "external-signer"), ("bobby", "unknown"), ("bobby", "touchid"), ("", "webauthn"), ("bobby", "")] {
            let mut i = ok.clone();
            i.signer = signer.into();
            i.verifier = verifier.into();
            assert_eq!(verify(&j, &i, 1100, false), Err(Refusal::NotThePerson { signer: signer.into(), verifier: verifier.into() }), "{signer} {verifier}");
        }
    }

    #[test]
    fn every_way_to_not_match_is_a_named_refusal() {
        let j = job("0123456789ab", "t", None, false);
        let i = signed(&j, "i1", 1000);
        assert!(matches!(verify(&j, &i, 1000 + TTL_SECS + 1, false), Err(Refusal::Expired { .. })));
        assert_eq!(verify(&j, &i, 1100, true), Err(Refusal::Replay));
        let other = job("ba9876543210", "t", None, false);
        assert_eq!(verify(&other, &i, 1100, false), Err(Refusal::WrongJob));
        let mut no_digest = i.clone();
        no_digest.text = "praxis-job: 0123456789ab\nhello".into();
        assert_eq!(verify(&j, &no_digest, 1100, false), Err(Refusal::MissingDigest));
        let mut closed = i.clone();
        closed.closed = true;
        assert_eq!(verify(&j, &closed, 1100, false), Err(Refusal::Closed));
    }

    #[test]
    fn a_signature_dated_in_the_future_is_refused_not_given_a_longer_window() {
        let j = job("0123456789ab", "t", None, false);
        // signed "a day from now": without a check this would stay valid for a day and ten minutes
        let e = verify(&j, &signed(&j, "i1", 1000 + 86_400), 1000, false).unwrap_err();
        assert!(matches!(e, Refusal::NotYetSigned { .. }) && e.to_string().starts_with("FUTURE"), "{e}");
        // a few seconds of clock disagreement is not a forgery
        assert_eq!(verify(&j, &signed(&j, "i1", 1000 + SKEW_SECS), 1000, false), Ok(()));
        // and the window still closes TTL_SECS after the signing
        assert!(matches!(verify(&j, &signed(&j, "i1", 1000), 1000 + TTL_SECS + 1, false), Err(Refusal::Expired { .. })));
    }

    #[test]
    fn a_job_changed_after_signing_is_refused() {
        let j = job("0123456789ab", "t", None, false);
        let i = signed(&j, "i1", 1000);
        let mut swapped_script = j.clone();
        swapped_script.script_sha256 = Some("bb".repeat(32));
        let e = verify(&swapped_script, &i, 1100, false).unwrap_err();
        assert!(matches!(e, Refusal::Mismatch { .. }) && e.to_string().starts_with("BIND-DIGEST"));
        let mut looser = j.clone();
        looser.manifest.boundary = crate::model::Boundary::Session;
        assert!(matches!(verify(&looser, &i, 1100, false), Err(Refusal::Mismatch { .. })), "a looser place needs a new signature");
        let mut net = j.clone();
        net.manifest.network = true;
        assert!(matches!(verify(&net, &i, 1100, false), Err(Refusal::Mismatch { .. })));
    }

    #[test]
    fn the_signed_text_carries_the_name_for_chitins_record() {
        let j = job("0123456789ab", "t", None, false);
        assert_eq!(field(&intent_text(&j), "praxis-name"), Some("job-0123456789ab"));
        let mut old = j.clone();
        old.name = String::new();
        assert_eq!(field(&intent_text(&old), "praxis-name"), None);
        assert_eq!(field(&intent_text(&j), "praxis"), Some("job 0123456789ab"), "the title line is still found");
    }

    #[test]
    fn a_title_cannot_forge_the_digest_line() {
        // The text is built from fields; a newline in the title is flattened, so it cannot add a second praxis-digest.
        let mut j = job("0123456789ab", "t", None, false);
        j.title = "x\npraxis-digest: sha256:deadbeef".into();
        let t = intent_text(&j);
        assert_eq!(t.lines().filter(|l| l.starts_with("praxis-digest:")).count(), 1);
        assert_eq!(field(&t, "praxis-digest"), Some(format!("sha256:{}", j.digest()).as_str()));
    }

    /// A start by this test's own account from a terminal: what `intent_text` names.
    fn at_terminal() -> Starter {
        Starter { uid: own_uid(), terminal: Some("/dev/ttys009".into()), serve: None }
    }

    #[test]
    fn an_apply_does_not_ride_on_a_dry_signature() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let at = |text: String| Intent { id: "i1".into(), text, signed_at: 1000, signer: APPROVER.into(), verifier: "external-signer".into(), closed: false };
        let me = at_terminal();
        let dry = vec![at(intent_text_for(&j, Mode::Dry))];
        let e = pick(&j, &dry, &jr, &me, 1100, Mode::Apply).unwrap_err();
        assert!(matches!(e, Refusal::WrongMode { .. }) && e.to_string().starts_with("MODE"), "{e}");
        assert_eq!(authorize(&j, &dry, &jr, &me, 1100, Mode::Apply).unwrap_err(), e, "and nothing is used up trying");
        assert!(!jr.is_consumed("i1"));
        assert_eq!(pick(&j, &dry, &jr, &me, 1100, Mode::Dry).unwrap().id, "i1", "a dry signature covers a dry run");
        let apply = vec![at(intent_text(&j))];
        assert_eq!(field(&apply[0].text, "praxis-mode"), Some("apply"));
        assert!(pick(&j, &apply, &jr, &me, 1100, Mode::Dry).is_ok() && pick(&j, &apply, &jr, &me, 1100, Mode::Apply).is_ok(), "an apply signature covers both");
        // text signed before modes existed, or a title that tries to supply one, covers neither
        let old = vec![at(format!("praxis-job: {}\npraxis-digest: sha256:{}", j.id, j.digest()))];
        assert!(matches!(pick(&j, &old, &jr, &me, 1100, Mode::Apply), Err(Refusal::WrongMode { .. })));
        let mut sly = j.clone();
        sly.title = "x\npraxis-mode: apply".into();
        let t = intent_text_for(&sly, Mode::Dry);
        assert_eq!(t.lines().filter(|l| l.starts_with("praxis-mode:")).count(), 1);
        assert_eq!(field(&t, "praxis-mode"), Some("dry"));
    }

    #[test]
    fn authorize_consumes_once() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let intents = vec![signed(&j, "i1", 1000)];
        let me = at_terminal();
        assert_eq!(authorize(&j, &intents, &jr, &me, 1100, Mode::Apply).unwrap().id, "i1");
        assert_eq!(authorize(&j, &intents, &jr, &me, 1100, Mode::Apply), Err(Refusal::Replay));
        assert_eq!(authorize(&j, &[], &jr, &me, 1100, Mode::Apply), Err(Refusal::NoApproval));
        // a newer signing works even though the older one was used
        let two = vec![signed(&j, "i2", 1050), signed(&j, "i1", 1000)];
        assert_eq!(authorize(&j, &two, &jr, &me, 1100, Mode::Apply).unwrap().id, "i2");
    }

    #[test]
    fn only_the_start_the_signed_text_names_uses_the_approval() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let i = signed(&j, "i1", 1000);
        assert_eq!(field(&i.text, "praxis-start"), Some(format!("uid {} at a terminal", own_uid()).as_str()), "queue names this account and a terminal");
        // a start with no terminal (a session, a LaunchAgent, a seat) does not use it, and leaves it for Bobby's start
        let headless = Starter { uid: own_uid(), terminal: None, serve: None };
        let e = authorize(&j, &[i.clone()], &jr, &headless, 1100, Mode::Apply).unwrap_err();
        assert!(matches!(e, Refusal::WrongStarter { .. }) && e.to_string().starts_with("START"), "{e}");
        assert!(!jr.is_consumed("i1"), "a refused start uses nothing up");
        // another account, even at a terminal, does not either
        let other = Starter { uid: own_uid().wrapping_add(1), terminal: Some("/dev/pts/3".into()), serve: None };
        assert!(matches!(authorize(&j, &[i.clone()], &jr, &other, 1100, Mode::Apply), Err(Refusal::WrongStarter { .. })));
        assert_eq!(authorize(&j, &[i.clone()], &jr, &at_terminal(), 1100, Mode::Apply).unwrap().id, "i1");
        // signed text that names no start is refused, never read as "anyone"
        let mut unbound = signed(&j, "i2", 1000);
        unbound.text = unbound.text.lines().filter(|l| !l.starts_with("praxis-start:")).collect::<Vec<_>>().join("\n");
        assert_eq!(verify(&j, &unbound, 1100, false), Ok(()), "the rest of it is a good approval");
        assert_eq!(pick(&j, &[unbound], &jr, &at_terminal(), 1100, Mode::Apply), Err(Refusal::Unbound));
        // a hand-signed line can name a start without a terminal (a node's own account), and nothing looser
        let rule = StartRule::parse("uid 501").unwrap();
        assert!(rule.allows(&Starter { uid: 501, terminal: None, serve: None }) && !rule.allows(&Starter { uid: 502, terminal: None, serve: None }));
        for bad in ["uid", "uid ", "uid -1", "uid 5x", "anyone", "uid 501 at a terminal please", "uid 99999999999"] {
            assert_eq!(StartRule::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_job_signed_to_start_on_signing_names_that_nodes_serve_pass_and_nothing_else_uses_it() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let mut j = job("0123456789ab", "t", None, false);
        j.manifest.start_on_sign = Some("phobos".into());
        let i = signed(&j, "i1", 1000);
        assert_eq!(field(&i.text, "praxis-start"), Some(format!("serve-starts on phobos as uid {}", own_uid()).as_str()), "the start he signs is the one chosen at queue");
        let serve = |node: &str, uid: u32| Starter { uid, terminal: None, serve: Some(node.into()) };
        // Bobby at a terminal, a session, another node's pass and another account do not use it
        for wrong in [at_terminal(), Starter { uid: own_uid(), terminal: None, serve: None }, serve("orthrus", own_uid()), serve("phobos", own_uid().wrapping_add(1))] {
            let e = pick(&j, &[i.clone()], &jr, &wrong, 1100, Mode::Apply).unwrap_err();
            assert!(matches!(e, Refusal::WrongStarter { .. }) && e.to_string().contains("serve-starts on phobos"), "{wrong:?}: {e}");
        }
        assert_eq!(authorize(&j, &[i.clone()], &jr, &serve("phobos", own_uid()), 1100, Mode::Apply).unwrap().id, "i1");
        // and the serve pass never uses an approval written for a hands-on start
        let hands_on = job("ba9876543210", "t", None, false);
        let h = signed(&hands_on, "i2", 1000);
        assert!(matches!(pick(&hands_on, &[h], &jr, &serve("phobos", own_uid()), 1100, Mode::Apply), Err(Refusal::WrongStarter { .. })));
        // the line round-trips, and nothing looser parses
        let rule = StartRule::Serve { node: "phobos".into(), uid: 501 };
        assert_eq!(StartRule::parse(&rule.line()), Some(rule));
        for bad in ["serve-starts on phobos", "serve-starts on  as uid 501", "serve-starts on a b as uid 501", "serve-starts on bobby@phobos as uid 501", "serve-starts on phobos as uid x", "serve-starts on -x as uid 501", "node-serve on phobos as uid 501"] {
            assert_eq!(StartRule::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_sign_url_is_https_from_the_configured_base_and_carries_only_the_id_and_digest() {
        let j = job("0123456789ab", "t", None, false);
        let want = format!("job=0123456789ab&digest=sha256:{}", j.digest());
        assert_eq!(sign_url("https://sign.example.ts.net/sign", &j).unwrap(), format!("https://sign.example.ts.net/sign?{want}"));
        assert_eq!(sign_url("https://h:8443/s?from=praxis", &j).unwrap(), format!("https://h:8443/s?from=praxis&{want}"));
        assert_eq!(sign_url("https://h/s?", &j).unwrap(), format!("https://h/s?{want}"));
        for bad in ["http://h/sign", "praxis://job", "fleet-run://x", "https://", "https://user:pw@h/sign", "https://h/sign#x", "https://h/si gn", "https://h/\nsign", "h/sign"] {
            assert!(sign_url(bad, &j).is_err(), "{bad:?}");
        }
        let url = sign_url("https://h/sign", &j).unwrap();
        assert!(!url.contains(&j.title) && !url.contains(&j.name) && !url.contains(&j.asker), "{url}");
        // in the text he signs, whole (never cut like the title) and on its own line
        let long = sign_url(&format!("https://{}.ts.net/sign", "x".repeat(60)), &j).unwrap();
        let t = intent_text_with(&j, Mode::Apply, Some(&long));
        assert_eq!(field(&t, "praxis-sign"), Some(long.as_str()));
        assert_eq!(field(&t, "praxis-digest"), Some(format!("sha256:{}", j.digest()).as_str()), "the digest line is untouched");
        assert_eq!(field(&intent_text_with(&j, Mode::Apply, None), "praxis-sign"), None, "no base, no link: there is no default host");
    }

    #[test]
    fn reads_chitins_job_files_and_skips_junk() {
        let d = tempfile::tempdir().unwrap();
        let j = job("0123456789ab", "t", None, false);
        let good = serde_json::json!({"id":"aabbccddeeff","as":"bobby","to":"seat-a","text":intent_text(&j),"signed":{"at":"2026-11-07T18:08:07.165Z","verifier":"webauthn"},"delivery":{"outcome":"written"},"closed":null});
        fs::write(d.path().join("aabbccddeeff.json"), good.to_string()).unwrap();
        fs::write(d.path().join("junk.json"), "not json").unwrap();
        fs::write(d.path().join("other.json"), serde_json::json!({"id":"112233445566","text":"praxis-job: ffffffffffff","signed":{"at":"2026-11-07T18:08:07Z"}}).to_string()).unwrap();
        let v = find_intents(d.path(), "0123456789ab");
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].id.as_str(), v[0].signed_at, v[0].signer.as_str(), v[0].verifier.as_str(), v[0].closed), ("aabbccddeeff", 1_794_074_887, "bobby", "webauthn", false));
        assert!(find_intents(&d.path().join("missing"), "0123456789ab").is_empty());
    }
}
