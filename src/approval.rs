//! Binding a chitin approval to a job. `praxis queue` asks chitin to put an intent in front of Bobby
//! whose text carries `praxis-job: <id>` and `praxis-digest: sha256:<hex>`. When he signs it (Touch ID),
//! chitin keeps it as a job file. `praxis run` finds that signed text, recomputes the digest from the
//! stored job, and refuses on any mismatch (break-glass 2026-11-07: "the approved text must carry the
//! digest, and praxis refuses a mismatch"). Single use is praxis's own ledger (`Journal::consume`).
use crate::clock;
use crate::journal::Journal;
use crate::model::{Job, Mode, Starter};
use crate::widening::{reasons, widenings, Widening};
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
            StartRule::Serve { node, uid } => format!("{SERVE_STARTS} on {} as uid {uid}", crate::chitin::Shown::new(node)),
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
    sign_link(base, &format!("job={}&digest=sha256:{}", job.id, job.digest()))
}

/// The https link to the sign page for a batch: the batch id and the digest of its job lines, nothing else.
pub fn batch_sign_url(base: &str, b: &Batch) -> Result<String, String> {
    sign_link(base, &format!("batch={}&digest=sha256:{}", b.id, b.digest))
}

fn sign_link(base: &str, query: &str) -> Result<String, String> {
    let bad = |why: &str| Err(format!("{SIGN_URL_BASE_ENV} {:?} {why}", crate::chitin::Shown::new(base).as_str()));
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
    Ok(format!("{base}{sep}{query}"))
}

fn sign_base() -> Option<String> {
    std::env::var(SIGN_URL_BASE_ENV).ok().filter(|b| !b.is_empty())
}

/// The sign link from this machine's `PRAXIS_SIGN_URL_BASE`; None when it is not set.
pub fn sign_url_here(job: &Job) -> Option<Result<String, String>> {
    sign_base().map(|b| sign_url(&b, job))
}

/// The batch's sign link from this machine's `PRAXIS_SIGN_URL_BASE`; None when it is not set.
pub fn batch_sign_url_here(b: &Batch) -> Option<Result<String, String>> {
    sign_base().map(|base| batch_sign_url(&base, b))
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
    let name = if job.name.is_empty() { String::new() } else { format!("\npraxis-name: {}", crate::chitin::Shown::new(&job.name)) };
    // Not cut to a length like the title: a cut link is a broken one. Every hidden char (`chitin::hidden`) shows as
    // `\u{XXXX}`, the same escape the reports use (`chitin::shown`), so none can add a line or reorder what Bobby reads.
    let sign = sign_url.map(|u| format!("\npraxis-sign: {}", crate::chitin::Shown::new(u))).unwrap_or_default();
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

/// A title as Bobby reads it in the signed text: every hidden char (`chitin::hidden`) shows as `\u{XXXX}`, the same
/// escape the reports use, so none can add a line or reorder the line; cut to 120 chars with each escape kept or
/// dropped whole (`Shown::cut`), so a cut never leaves half an escape.
fn one_line(s: &str) -> String {
    crate::chitin::Shown::cut(s, 120).into_string()
}

/// The only title whose approval runs a job: praxis queues every intent as this title (src/chitin.rs).
pub const APPROVER: &str = "bobby";
/// The verifiers chitin names when a person signed (chitin src/pending.ts writeJob): a declared signer
/// executable (Touch ID on the Mac) or a passkey. Any other value, or none, is not a person's signature.
pub const VERIFIERS: &[&str] = &["external-signer", "webauthn"];

/// What a named chitin seat's own key verifies as, when a policy class names that seat as its approver
/// (`policy::Approver::Seats`). Never counts for a job with no class, or a class with `approver: "bobby"`.
pub const SEAT_VERIFIER: &str = "chitin-seat-key";

/// Is `intent` signed by someone who may approve this job? `seats`: the job's class's named seats, when its
/// class says `approver: {"seats": [...]}`; None for a bobby-class job (no class, or `approver: "bobby"`) and
/// for every caller that has not been taught about classes (`verify`, unchanged).
fn signer_ok(intent: &Intent, seats: Option<&[String]>) -> bool {
    if intent.signer == APPROVER {
        return VERIFIERS.contains(&intent.verifier.as_str());
    }
    match seats {
        Some(seats) => seats.iter().any(|s| s == &intent.signer) && intent.verifier == SEAT_VERIFIER,
        None => false,
    }
}

/// The line key that lists one job of a batch: `praxis-batch-job: <id> sha256:<digest> <name>`.
const BATCH_JOB: &str = "praxis-batch-job: ";

/// One signature for several safe jobs (Bobby's rule: batch the safe acts into one signature, name what was left
/// out, sign each widening alone). Its text lists every job with its own digest, so the one signature binds each of
/// them: each runs once (`Intent::use_key`), and each is refused if it changed after signing. A job that widens
/// (`widening::widenings`) is never in it: it is left out, named with its reasons, and signed alone.
#[derive(Clone, Debug)]
pub struct Batch {
    /// The first 12 hex of `digest`: names the batch on the sign link.
    pub id: String,
    /// sha256 of the job lines, so the link names exactly this set of jobs at these digests.
    pub digest: String,
    pub asker: String,
    pub start: StartRule,
    pub jobs: Vec<Job>,
    /// Jobs asked for that widen, each with its reasons. Not covered by the signature.
    pub left_out: Vec<(Job, Vec<Widening>)>,
}

impl Batch {
    /// Sorts the jobs into the safe ones, signed together, and the widenings, left out. Refused when nothing is
    /// left to batch (a widening is queued alone), or when the safe jobs do not share one asker and one start
    /// (the intent comes from one seat and its start line names one start).
    pub fn of(jobs: &[Job]) -> Result<Batch, String> {
        if jobs.is_empty() {
            return Err("a batch needs at least one job".into());
        }
        let (mut safe, mut left_out): (Vec<Job>, Vec<(Job, Vec<Widening>)>) = (vec![], vec![]);
        for j in jobs {
            if safe.iter().chain(left_out.iter().map(|(x, _)| x)).any(|x| x.id == j.id) {
                continue;
            }
            match widenings(j) {
                w if w.is_empty() => safe.push(j.clone()),
                w => left_out.push((j.clone(), w)),
            }
        }
        if safe.is_empty() {
            let named = left_out.iter().map(|(j, w)| format!("{} {}: {}", j.id, crate::chitin::Shown::new(&j.name), crate::chitin::Shown::new(&reasons(w)))).collect::<Vec<_>>().join(" | ");
            return Err(format!("nothing to batch: each job widens what it may do, and a widening is signed alone; queue it alone (praxis queue, without --no-chitin) [{named}]"));
        }
        let asker = safe[0].asker.clone();
        if let Some(o) = safe.iter().find(|j| j.asker != asker) {
            return Err(format!("a batch is asked for by one seat: {} is from {}, {} is from {}", safe[0].id, crate::chitin::Shown::new(&asker), o.id, crate::chitin::Shown::new(&o.asker)));
        }
        let start = StartRule::for_job(&safe[0]);
        if let Some(o) = safe.iter().find(|j| StartRule::for_job(j) != start) {
            return Err(format!("a batch is started one way: {} starts by {}, {} by {}", safe[0].id, crate::chitin::Shown::new(&start.line()), o.id, crate::chitin::Shown::new(&StartRule::for_job(o).line())));
        }
        let digest = crate::digest::sha256_hex(batch_lines(&safe).as_bytes());
        Ok(Batch { id: digest[..12].to_string(), digest, asker, start, jobs: safe, left_out })
    }
}

fn batch_lines(jobs: &[Job]) -> String {
    jobs.iter().map(|j| format!("{BATCH_JOB}{} sha256:{} {}", j.id, j.digest(), crate::chitin::Shown::new(&j.name))).collect::<Vec<_>>().join("\n")
}

/// The text of a batch intent: what Bobby reads on the sign page. One line per job (id, digest, name), the start
/// line, then what was left out and why, under a plain heading. Every line is built from fields with control
/// characters removed, so nothing in a left-out job can add a job line.
pub fn batch_text(b: &Batch) -> String {
    batch_text_with(b, batch_sign_url_here(b).and_then(Result::ok).as_deref())
}

pub fn batch_text_with(b: &Batch, sign_url: Option<&str>) -> String {
    let flat = |s: &str| crate::chitin::Shown::new(s);
    // praxis-batch-id and praxis-batch-digest are what the sign page matches a `?batch=<id>&digest=sha256:<hex>` link
    // against (chitin#211), as it matches praxis-job and praxis-digest for one job's link.
    // A batch is asked for to start its jobs, so it is signed for apply, which covers a dry run of each too
    // (`mode_ok`); text with no mode line covers neither.
    let mut t = format!(
        "praxis-batch: {} jobs, one signature; each runs once\npraxis-batch-id: {}\npraxis-batch-digest: sha256:{}\n{}\npraxis-mode: {}\npraxis-start: {}",
        b.jobs.len(),
        b.id,
        b.digest,
        batch_lines(&b.jobs),
        Mode::Apply.as_str(),
        b.start.line()
    );
    if !b.left_out.is_empty() {
        t.push_str("\nleft out, signed alone:");
        for (j, w) in &b.left_out {
            t.push_str(&format!("\n  {} {}: {}", j.id, flat(&j.name), flat(&reasons(w))));
        }
    }
    if let Some(u) = sign_url {
        t.push_str(&format!("\npraxis-sign: {}", flat(u)));
    }
    let titles = b.jobs.iter().map(|j| j.title.as_str()).collect::<Vec<_>>().join("; ");
    t.push_str(&format!("\npraxis: {} jobs from {}: {}", b.jobs.len(), flat(&b.asker), one_line(&titles)));
    t
}

fn is_batch(text: &str) -> bool {
    text.lines().any(|l| l.starts_with(BATCH_JOB))
}

/// The digests a batch text lists for this job (one, unless the text was made by hand).
fn batch_digests<'a>(text: &'a str, job_id: &str) -> Vec<&'a str> {
    text.lines()
        .filter_map(|l| l.strip_prefix(BATCH_JOB))
        .filter_map(|r| {
            let mut w = r.split_whitespace();
            (w.next()? == job_id).then(|| w.next()).flatten()
        })
        .collect()
}

/// Does this signed text name this job: its own intent, or a line of a batch?
fn names_job(text: &str, job_id: &str) -> bool {
    if is_batch(text) {
        !batch_digests(text, job_id).is_empty()
    } else {
        field(text, "praxis-job") == Some(job_id)
    }
}

/// The digest the signed text binds for this job.
fn signed_digest<'a>(text: &'a str, job_id: &str) -> Result<&'a str, Refusal> {
    let d = if is_batch(text) {
        match batch_digests(text, job_id).as_slice() {
            [d] => *d,
            _ => return Err(Refusal::WrongJob),
        }
    } else {
        if field(text, "praxis-job") != Some(job_id) {
            return Err(Refusal::WrongJob);
        }
        field(text, "praxis-digest").ok_or(Refusal::MissingDigest)?
    };
    d.strip_prefix("sha256:").ok_or(Refusal::MissingDigest)
}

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

impl Intent {
    /// The key the single-use ledger records when this approval starts this job: the intent itself, or for a batch,
    /// the intent and the job, so one signature starts each job in it once.
    pub fn use_key(&self, job_id: &str) -> String {
        if is_batch(&self.text) {
            format!("{}_{job_id}", self.id)
        } else {
            self.id.clone()
        }
    }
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
    /// A batch signature names a job that widens; a widening is signed alone.
    Widening { reasons: String },
    /// A detached run's start ticket does not hold (`starter_for_detached_run`).
    Ticket(crate::chitin::Shown),
    /// A use the record cannot place: written under a class record, before uses named their sign, so it may have been
    /// this one (`ops::sign_use`). Refused, never taken as unused.
    UseUnknown,
    /// The verb this sign names never starts this job (`verb_takes`): the reason, in that entry point's words.
    NoSuchStart(String),
    /// The job's own state refuses every start now (`ops::job_startable`: retired, done, running, its sitting retired,
    /// or an earlier step open): the reason, in the run gate's words. Show reads it so it names no start the gate refuses.
    JobState(String),
    /// A record the decision needs (the signed intents, the used-sign ledger) could not be read. A read error is never
    /// read as "nothing signed" or "not used": the start is refused and says which record and why.
    Unreadable(String),
}

impl fmt::Display for Refusal {
    /// The whole text is escaped on the way out (`chitin::Shown`), so no field (signer, verifier, signed text, names,
    /// reasons, a ticket's cause) can reach a person with a hidden char intact.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut raw = String::new();
        self.write_raw(&mut raw)?;
        f.write_str(crate::chitin::Shown::new(&raw).as_str())
    }
}

impl Refusal {
    fn write_raw(&self, f: &mut impl fmt::Write) -> fmt::Result {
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
            Refusal::NotThePerson { signer, verifier } => write!(f, "NOT-THE-PERSON: signed as \"{signer}\" by \"{verifier}\"; only {APPROVER} signing with {} counts", VERIFIERS.join(" or ")),
            Refusal::Unbound => write!(f, "START: the signed text does not say who may start the run (no praxis-start line); queue it again and sign the new text"),
            Refusal::WrongStarter { named, got } => write!(f, "START: the approval is for a start by {named}; this start is {got}, so it is not used"),
            Refusal::Widening { reasons } => write!(f, "WIDENING: this job widens what it may do ({reasons}); a batch signature never covers it, it is signed alone"),
            Refusal::Ticket(why) => write!(f, "START: {why}; a detached run starts only on the ticket its foreground start, at a terminal, issued"),
            Refusal::UseUnknown => write!(f, "USE-UNKNOWN: the record cannot tell whether this sign was used (a use recorded under this signer's class does not name which sign it took); it is not taken as unused, so it starts nothing; sign again"),
            Refusal::NoSuchStart(why) => write!(f, "START: {why}"),
            Refusal::JobState(why) => write!(f, "STATE: {why}; no start is named while it is so"),
            Refusal::Unreadable(why) => write!(f, "UNREADABLE: {why}; nothing was used or started"),
        }
    }
}
impl std::error::Error for Refusal {}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(": ")).map(str::trim)
}

/// Is `intent` a valid, unused approval for `job` right now, as a bobby-class job (no seat ever counts)? The
/// rule every caller had before classes existed. `verify_as` is the seat-aware form; this is `verify_as(...,
/// None)`, kept at its own name and signature so none of its ~45 existing call sites need to change.
pub fn verify(job: &Job, intent: &Intent, now: u64, consumed: bool) -> Result<(), Refusal> {
    verify_as(job, intent, now, consumed, None)
}

/// As `verify`, but a signer named in `seats` (the job's class's approver seats) counts too, if signed with its
/// own chitin seat key (`SEAT_VERIFIER`). `seats` is None for a job with no class, or a bobby-class one: then
/// this is exactly `verify`.
/// The text is either the job's own intent or a batch that lists it; either way its digest must match. A batch
/// never covers a job that widens, whatever its text says: the rule is read from the job's own signed fields.
pub fn verify_as(job: &Job, intent: &Intent, now: u64, consumed: bool, seats: Option<&[String]>) -> Result<(), Refusal> {
    if !names_job(&intent.text, &job.id) {
        return Err(Refusal::WrongJob);
    }
    if !signer_ok(intent, seats) {
        return Err(Refusal::NotThePerson { signer: intent.signer.clone(), verifier: intent.verifier.clone() });
    }
    let signed = signed_digest(&intent.text, &job.id)?;
    let current = job.digest();
    if signed != current {
        return Err(Refusal::Mismatch { signed: signed.to_string(), now: current });
    }
    if is_batch(&intent.text) {
        let w = widenings(job);
        if !w.is_empty() {
            return Err(Refusal::Widening { reasons: reasons(&w) });
        }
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
/// newest first. A file that does not parse is skipped, never trusted. No intents folder yet reads as nothing signed;
/// any other error reading the folder, an entry or a file is a refusal (`Refusal::Unreadable`), never "nothing signed",
/// so a signing record that could not be read is never reported as absent.
pub fn find_intents(chitin_jobs_dir: &Path, job_id: &str) -> Result<Vec<Intent>, Refusal> {
    let unreadable = |what: String, e: std::io::Error| Refusal::Unreadable(format!("chitin's signed intents ({what}) could not be read: {e}"));
    let rd = match std::fs::read_dir(chitin_jobs_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(unreadable(chitin_jobs_dir.display().to_string(), e)),
    };
    let mut files = vec![];
    for e in rd {
        let e = e.map_err(|err| unreadable(chitin_jobs_dir.display().to_string(), err))?;
        if !e.file_name().to_string_lossy().ends_with(".json") {
            continue;
        }
        let t = e.file_type().map_err(|err| unreadable(e.path().display().to_string(), err))?;
        if t.is_file() {
            let bytes = std::fs::read(e.path()).map_err(|err| unreadable(e.path().display().to_string(), err))?;
            files.push(bytes);
        }
    }
    let mut v: Vec<Intent> = files
        .into_iter()
        .filter_map(|bytes| {
            let j: Value = serde_json::from_slice(&bytes).ok()?;
            let text = j.get("text")?.as_str()?.to_string();
            names_job(&text, job_id).then_some(())?;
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
    Ok(v)
}

/// Where a job's sign stands, read from chitin's signed intents and praxis's own single-use ledger. A sign says
/// "may run"; it starts nothing. This is what `praxis show` says after a sign (PRAXIS-GAPS gap 1), so a signed job
/// never reads as one still waiting for its sign.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SignState {
    /// No signed intent names this job.
    Unsigned,
    /// Signed, still inside its window, and no run has used it. `verb` is the start the sign names, as a real entry point
    /// takes it, and the gate admitted that start (a sign a real start would refuse is `DoesNotHold`, never this).
    /// `start` is the signed start line, for who starts it.
    /// `seen`: dry runs on it, which never use a sign up.
    SignedNotStarted { intent: String, signed_at: u64, until: u64, verb: Verb, start: StartRule, seen: Seen },
    /// A start took this sign (the ledger or a use fact has it). `seen` says whether a start Activity is recorded for
    /// it: only then does the line say a run started on it. With none it reads `taken`, never "not started": a start on
    /// another node does not sync here, only its ended run.
    Used { intent: String, signed_at: u64, seen: Seen },
    /// Signed, never taken by a start, and its window closed. `seen`: dry runs on it, if any.
    Lapsed { intent: String, signed_at: u64, until: u64, seen: Seen },
    /// Signed, but it can never start this job: the reason is the run's own refusal.
    DoesNotHold { intent: String, signed_at: u64, why: String },
    /// Signed, and the job belongs to another machine (`node`): a start here is refused, and this record knows of a start
    /// there only after a sync, so neither "not started" nor what starts it here is said.
    Elsewhere { intent: String, signed_at: u64, node: String },
}

/// What the record holds of a sign's Activities (`ops::sign_seen`), for show's wording only; the gate reads `Use`.
/// A sign is said to be used by a run only with a recorded start Activity (`started`).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Seen {
    /// A start Activity recorded on this sign: what it was ("run <id> started on it", or a hands step's resume) and when.
    pub started: Option<(String, String)>,
    /// When a start took this sign, from the use fact that names it; None when no fact names it (this node's ledger
    /// alone has it, or nothing does).
    pub taken_at: Option<String>,
    /// Dry runs recorded on this sign. A dry run never uses a sign up, and it is not a start of the apply.
    pub dry_runs: usize,
}

/// Whether a run used a sign, as the record can tell (`ops::sign_use`): never, yes, or the record cannot say (a use
/// written before uses named their sign, by a class record that more than one sign could be), or could not be read.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Use {
    Unused,
    Used,
    Unknown,
    /// This node's ledger could not be read for the sign: why. A new sign would not help, so none is asked for.
    Unreadable(String),
}

impl Use {
    /// This node's own single-use ledger, which names the sign it used.
    pub fn of_ledger(consumed: bool) -> Use {
        if consumed {
            Use::Used
        } else {
            Use::Unused
        }
    }
}

/// The verbs that start a job, as the real entry points take them. Each puts the gate a fixed mode and start:
/// - `RunDry`: `praxis run <id>`, in the foreground (`ops::check`, then `ops::run_job`);
/// - `RunApply`: `praxis run <id> --apply`, checked and ticketed at the terminal, then detached (`ops::check_start`,
///   `ops::detached_start_ticket`, `praxis __run`);
/// - `Resume`: `praxis resume <id>`, after Bobby's hands step (`ops::resume`);
/// - `Serve(node)`: the `praxis serve-starts` pass on that node (`ops::serve_starts`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Verb {
    RunDry,
    RunApply,
    Resume,
    Serve(String),
}

impl Verb {
    /// The verb a real start is: a hands step's start is a resume; a serve pass's is that node's serve; else a run.
    pub fn of_start(resume: bool, starter: &Starter, mode: Mode) -> Verb {
        match (resume, &starter.serve, mode) {
            (true, _, _) => Verb::Resume,
            (false, Some(n), _) => Verb::Serve(n.clone()),
            (false, None, Mode::Apply) => Verb::RunApply,
            (false, None, Mode::Dry) => Verb::RunDry,
        }
    }
    /// The verb that starts `job` for real, as `praxis queue` signs it: its resume, its serve node, or a run with apply.
    pub fn for_job(job: &Job) -> Verb {
        match (&job.hands, &job.manifest.start_on_sign) {
            (Some(_), _) => Verb::Resume,
            (None, Some(n)) => Verb::Serve(n.clone()),
            (None, None) => Verb::RunApply,
        }
    }
    /// Only `praxis run` without `--apply` is dry; every other verb applies.
    pub fn mode(&self) -> Mode {
        if *self == Verb::RunDry {
            Mode::Dry
        } else {
            Mode::Apply
        }
    }
    /// The command, as a person reads it.
    pub fn command(&self, job_id: &str) -> String {
        match self {
            Verb::RunDry => format!("`praxis run {job_id}` (dry)"),
            Verb::RunApply => format!("`praxis run {job_id} --apply`"),
            Verb::Resume => format!("`praxis resume {job_id}`"),
            Verb::Serve(n) => format!("`praxis serve-starts` on {}", crate::chitin::Shown::new(n)),
        }
    }
}

/// Can this verb start this job at all, before any sign is read? The rule each entry point applies: a hands step is
/// only resumed and a script only run; a dry run needs the job's dry mode; the serve pass on a node starts only a job
/// queued to start on that node (`ops::serve_starts` looks at no other). Err says why, in the entry point's words.
pub fn verb_takes(job: &Job, verb: &Verb) -> Result<(), String> {
    match (verb, &job.hands) {
        (Verb::Resume, None) => Err(format!("job {} has a script: use run, not resume", job.id)),
        (Verb::RunDry | Verb::RunApply | Verb::Serve(_), Some(_)) => Err(format!("job {} is a hands step: use resume, not run", job.id)),
        (Verb::RunDry, None) if !job.manifest.dry_mode => Err(format!("job {} declares no dry mode (queue --dry-mode, or a `# praxis-dry-mode: yes` line near the top of the script for start-script and imports), so a dry run would not be safe and its script was not run", job.id)),
        (Verb::Serve(n), None) if job.manifest.start_on_sign.as_deref() != Some(n.as_str()) => Err(match &job.manifest.start_on_sign {
            Some(m) => format!("the serve-starts pass on {} never starts job {}: it was queued to start on {}", crate::chitin::Shown::new(n), job.id, crate::chitin::Shown::new(m)),
            None => format!("the serve-starts pass on {} never starts job {}: it was not queued to start on a sign (queue --start-on-sign)", crate::chitin::Shown::new(n), job.id),
        }),
        _ => Ok(()),
    }
}

/// One start of a job on one sign, as `ops::start_plan` decides it: the verb and start put to the gate, what the record
/// says of the sign's use, and the gate's answer. The run gate (`ops::gate`) and `praxis show` (`sign_state`) both
/// read this one result, so show says "signed, not started" only for a start a real entry point admits.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Plan {
    pub verb: Verb,
    pub starter: Starter,
    pub used: Use,
    pub admitted: Result<(), Refusal>,
}

/// The decision `ops::start_plan` makes, given what it read from the record: may `verb`, started by `starter`, start
/// `job` on `intent` now? First whether the verb ever starts the job (`verb_takes`), then the gate (`admit`) in the
/// verb's mode. `class_seats` is the job's class's approver seats; `praxis run --apply` counts none: that is how its
/// start behaves today, kept so show and the start agree; letting a class seat's sign start it is its own change.
pub fn plan(job: &Job, intent: &Intent, verb: &Verb, starter: &Starter, used: Use, class_seats: Option<&[String]>, now: u64) -> Plan {
    let seats = if *verb == Verb::RunApply { None } else { class_seats };
    let admitted = verb_takes(job, verb).map_err(Refusal::NoSuchStart).and_then(|()| admit(job, intent, now, used.clone(), seats, verb.mode(), starter));
    Plan { verb: verb.clone(), starter: starter.clone(), used, admitted }
}

/// The sign state of `job` at `now`: a usable sign first, else the newest one's. `plan` is `ops::start_plan` for the
/// start each sign names (`named_start`): the same decision the run gate makes for that start. `seen` is what the
/// record holds of each sign's Activities (`ops::sign_seen`), for the wording.
pub fn sign_state(intents: &[Intent], plan: &dyn Fn(&Intent) -> Plan, seen: &dyn Fn(&Intent) -> Seen) -> SignState {
    let of = |i: &Intent| {
        let p = plan(i);
        let seen = seen(i);
        let until = i.signed_at + TTL_SECS;
        match p.admitted {
            // Admitted, so the gate read the start line: the parse cannot fail.
            Ok(()) => match field(&i.text, "praxis-start").and_then(StartRule::parse) {
                Some(start) => SignState::SignedNotStarted { intent: i.id.clone(), signed_at: i.signed_at, until, verb: p.verb, start, seen },
                None => SignState::DoesNotHold { intent: i.id.clone(), signed_at: i.signed_at, why: Refusal::Unbound.to_string() },
            },
            Err(Refusal::Replay) => SignState::Used { intent: i.id.clone(), signed_at: i.signed_at, seen },
            Err(Refusal::Expired { .. }) if p.used == Use::Used => SignState::Used { intent: i.id.clone(), signed_at: i.signed_at, seen },
            Err(Refusal::Expired { .. }) if p.used == Use::Unknown => SignState::DoesNotHold { intent: i.id.clone(), signed_at: i.signed_at, why: Refusal::UseUnknown.to_string() },
            Err(Refusal::Expired { .. }) => SignState::Lapsed { intent: i.id.clone(), signed_at: i.signed_at, until, seen },
            Err(e) => SignState::DoesNotHold { intent: i.id.clone(), signed_at: i.signed_at, why: e.to_string() },
        }
    };
    let states: Vec<SignState> = intents.iter().map(of).collect();
    states.iter().find(|s| matches!(s, SignState::SignedNotStarted { .. })).or(states.first()).cloned().unwrap_or(SignState::Unsigned)
}

impl SignState {
    /// One plain line: what was signed, whether anything started, and what starts it.
    pub fn line(&self, job_id: &str) -> String {
        use crate::clock::iso;
        // The intent id is read from chitin's job file, not checked as a key here: outside text.
        let shown = |i: &str| crate::chitin::Shown::new(i).to_string();
        match self {
            SignState::Unsigned => "sign: not signed yet".into(),
            SignState::SignedNotStarted { intent, signed_at, until, verb, start, seen } => format!(
                "sign: signed at {} (intent {intent}, {}), {}. The sign says may run; it starts nothing. {}. It holds until {}; after that it must be signed again",
                iso(*signed_at),
                verb.mode().as_str(),
                not_started(seen),
                what_starts(job_id, verb, start),
                iso(*until),
                intent = shown(intent)
            ),
            SignState::Used { intent, signed_at, seen } => match (&seen.started, &seen.taken_at) {
                (Some((what, at)), _) => format!("sign: signed at {} (intent {intent}); used: {} at {} (praxis runs)", iso(*signed_at), shown(what), shown(at), intent = shown(intent)),
                (None, Some(at)) => format!("sign: signed at {} (intent {intent}); taken for a start at {}; no start is recorded on this machine", iso(*signed_at), shown(at), intent = shown(intent)),
                (None, None) => format!("sign: signed at {} (intent {intent}); taken for a start (this node's ledger has it; no use fact names when); no start is recorded on this machine", iso(*signed_at), intent = shown(intent)),
            },
            SignState::Lapsed { intent, signed_at, until, seen } => format!("sign: signed at {} (intent {intent}), {}; the sign lapsed at {}. Sign again, then start it inside the window", iso(*signed_at), if seen.dry_runs > 0 { not_started(seen) } else { "never started".into() }, iso(*until), intent = shown(intent)),
            SignState::DoesNotHold { intent, signed_at, why } => format!("sign: signed at {} (intent {intent}), but it cannot start this job: {}", iso(*signed_at), crate::chitin::Shown::new(why), intent = shown(intent)),
            SignState::Elsewhere { intent, signed_at, node } => format!("sign: signed at {} (intent {intent}); it belongs to machine {}, not this one. A start there is known here only after the next sync", iso(*signed_at), shown(node), intent = shown(intent)),
        }
    }

    /// The state as one word, for JSON readers such as the approval page.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignState::Unsigned => "unsigned",
            SignState::SignedNotStarted { .. } => "signed-not-started",
            SignState::Used { seen: Seen { started: Some(_), .. }, .. } => "used",
            // No start is on this record; one on another machine may not have synced, so the word claims none either way.
            SignState::Used { .. } => "taken",
            SignState::Lapsed { .. } => "lapsed",
            SignState::DoesNotHold { .. } => "does-not-hold",
            SignState::Elsewhere { .. } => "elsewhere",
        }
    }

    pub fn is_signed(&self) -> bool {
        !matches!(self, SignState::Unsigned)
    }
}

/// "not started", or, when dry runs ran on the sign, that only they did: a dry run is not the start of the apply.
fn not_started(seen: &Seen) -> String {
    match seen.dry_runs {
        0 => "not started".into(),
        1 => "dry runs only (1); an apply has not started".into(),
        n => format!("dry runs only ({n}); an apply has not started"),
    }
}

/// What starts a signed job, as the run gate reads the sign: a dry sign never starts an apply, and a hands step is
/// started by `praxis resume` (at a terminal) after Bobby's step, never by `praxis run` or the serve pass.
fn what_starts(job_id: &str, verb: &Verb, start: &StartRule) -> String {
    let who = match start {
        StartRule::Uid { uid, terminal: true } => format!("uid {uid} at a terminal"),
        StartRule::Uid { uid, terminal: false } => format!("uid {uid}"),
        StartRule::Serve { node, uid } => format!("the serve-starts pass on {} as uid {uid}", crate::chitin::Shown::new(node)),
    };
    let cmd = verb.command(job_id);
    match verb {
        Verb::RunDry => format!("It covers a dry run only, never an apply: what it starts changes nothing, and an apply needs a sign for apply. What starts the dry run: {who} runs {cmd}"),
        Verb::Serve(_) => format!("What starts it: {who}, at its next look"),
        Verb::Resume => format!("What starts it: {who}, after Bobby does the hands step, runs {cmd}"),
        Verb::RunApply => format!("What starts it: {who} runs {cmd}"),
    }
}

/// The run gate's decision for one intent: may this start, in this mode, use this sign now? `ops::start_plan` (through
/// `plan`) is its caller for every real start and for show. `used`: what the record says of this sign's use; a use the
/// record cannot place is refused, never taken as unused, and a ledger that could not be read is refused first, by its
/// own name, whatever else holds for the sign.
pub fn admit(job: &Job, intent: &Intent, now: u64, used: Use, seats: Option<&[String]>, mode: Mode, starter: &Starter) -> Result<(), Refusal> {
    if let Use::Unreadable(why) = used {
        return Err(Refusal::Unreadable(why));
    }
    verify_as(job, intent, now, used == Use::Used, seats)?;
    if used == Use::Unknown {
        return Err(Refusal::UseUnknown);
    }
    mode_ok(intent, mode)?;
    verify_start(intent, starter)
}

/// The start a sign names, as the verb that would start it puts it to the gate (`Verb::of_start`, the same rule the
/// real entry points use):
/// - a hands step: `praxis resume` at a terminal, whatever the start line says, so a serve line fails the gate as it
///   does at a real resume;
/// - a serve line: the serve-starts pass on that node;
/// - a uid line: `praxis run` by that uid (at a terminal if the line says so), with `--apply` if the sign is for apply.
/// A text with no mode line, or one no run reads, is put as a dry run, which `mode_ok` refuses for it; a text with no
/// start line no run reads is put as this account at a terminal, which `verify_start` refuses as unbound.
pub fn named_start(job: &Job, intent: &Intent) -> (Verb, Starter) {
    let signed = field(&intent.text, "praxis-mode").and_then(Mode::parse).unwrap_or(Mode::Dry);
    let rule = field(&intent.text, "praxis-start").and_then(StartRule::parse).unwrap_or(StartRule::Uid { uid: own_uid(), terminal: true });
    let at_terminal = |uid: u32| Starter { uid, terminal: Some("a terminal".into()), serve: None };
    let starter = match (&rule, job.hands.is_some()) {
        (StartRule::Uid { uid, .. } | StartRule::Serve { uid, .. }, true) => at_terminal(*uid),
        (StartRule::Uid { uid, terminal: true }, false) => at_terminal(*uid),
        (StartRule::Uid { uid, terminal: false }, false) => Starter { uid: *uid, terminal: None, serve: None },
        (StartRule::Serve { node, uid }, false) => Starter { uid: *uid, terminal: None, serve: Some(node.clone()) },
    };
    (Verb::of_start(job.hands.is_some(), &starter, signed), starter)
}

/// The first intent `admit` lets through, newest first; else the newest one's refusal (so the message says why the
/// most recent signing did not work), or `NoApproval` when nothing is signed.
pub fn first_admitted(intents: &[Intent], admit: &mut dyn FnMut(&Intent) -> Result<(), Refusal>) -> Result<Intent, Refusal> {
    let mut first_err = None;
    for i in intents {
        match admit(i) {
            Ok(()) => return Ok(i.clone()),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    Err(first_err.unwrap_or(Refusal::NoApproval))
}

/// What a foreground `praxis run --apply` hands the run it detaches (the review's rule for #31 against #28): the
/// signature is checked at the terminal, before the run detaches, and the detached run, which has no terminal, starts
/// on this instead of opening /dev/tty. It binds the run id, the job, its digest (script, manifest, arguments), its
/// boundary, a digest of the inputs, the approval it was checked against, and the start that checked it.
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct StartTicket {
    pub run: String,
    pub job: String,
    pub digest: String,
    pub boundary: String,
    pub inputs: String,
    pub intent: String,
    pub starter: Starter,
}

impl StartTicket {
    /// The journal key a terminal start writes when it issues the ticket: only `issue_start_ticket` writes it, so a
    /// ticket made by hand (by a process with no terminal) names no issued key and is refused.
    /// Fails closed: a ticket that cannot be written out has no key, so it is neither issued nor redeemed.
    fn issued_key(&self) -> Result<String, Refusal> {
        let canon = serde_json::to_string(self).map_err(|e| Refusal::Ticket(format!("run {}: the start ticket could not be written out: {}", crate::chitin::Shown::new(&self.run), crate::chitin::Shown::new(&format!("{e:#}"))).into()))?;
        Ok(format!("start-ticket_{}_{}", self.run, &crate::digest::sha256_hex(canon.as_bytes())[..32]))
    }
    fn redeemed_key(&self) -> String {
        format!("start-ticket-run_{}", self.run)
    }
}

/// sha256 of the inputs as the start was given them.
/// Fails closed: inputs that cannot be written out have no digest, never the digest of an empty string.
pub fn inputs_digest(inputs: &std::collections::BTreeMap<String, String>) -> Result<String, Refusal> {
    let canon = serde_json::to_string(inputs).map_err(|e| Refusal::Ticket(format!("the start's inputs could not be written out: {}", crate::chitin::Shown::new(&format!("{e:#}"))).into()))?;
    Ok(crate::digest::sha256_hex(canon.as_bytes()))
}

/// In the foreground, before the run detaches (`praxis run --apply`): records that this terminal start issued the
/// ticket for `intent`, once. The caller's gate already admitted `intent` for this start: `ops::detached_start_ticket`
/// picks it through `ops::start_plan`, as every start does, so this decides nothing about the sign. The sign is used up
/// only in the detached run, through the same gate. Err is the refusal, naming its cause; the run must not detach.
pub fn issue_start_ticket(job: &Job, inputs: &std::collections::BTreeMap<String, String>, run_id: &str, i: &Intent, journal: &Journal, starter: &Starter) -> Result<StartTicket, Refusal> {
    let t = StartTicket { run: run_id.into(), job: job.id.clone(), digest: job.digest(), boundary: job.manifest.boundary.as_str().into(), inputs: inputs_digest(inputs)?, intent: i.id.clone(), starter: starter.clone() };
    match journal.consume(&t.issued_key()?) {
        Ok(true) => Ok(t),
        Ok(false) => Err(Refusal::Ticket(format!("run {} already has a start ticket", crate::chitin::Shown::new(run_id)).into())),
        Err(e) => Err(Refusal::Ticket(format!("run {}: the start ticket could not be recorded: {}", crate::chitin::Shown::new(run_id), crate::chitin::Shown::new(&format!("{e:#}"))).into())),
    }
}

/// In the detached run: the start to check the signature with, in place of `this_start()`. The ticket must have been
/// issued by a terminal start (`issue_start_ticket`), for this run, this job as it is now (digest and boundary)
/// and these inputs, by this account, and not used before. The sign is then checked again by the run's own gate
/// (`ops::start_plan` with the returned start), so an expired, replayed or changed signature is still refused.
/// Every failure names its cause; one that is not the ticket's (the record could not be read or written) refuses too.
pub fn starter_for_detached_run(ticket: &StartTicket, job: &Job, inputs: &std::collections::BTreeMap<String, String>, run_id: &str, journal: &Journal) -> Result<Starter, Refusal> {
    let bad = |why: &str| Err(Refusal::Ticket(format!("run {}: {}", crate::chitin::Shown::new(run_id), crate::chitin::Shown::new(why)).into()));
    if ticket.run != run_id || ticket.job != job.id {
        return bad("the start ticket is for another run or job");
    }
    if ticket.digest != job.digest() || ticket.boundary != job.manifest.boundary.as_str() {
        return bad("the job changed since its start was checked");
    }
    if ticket.inputs != inputs_digest(inputs)? {
        return bad("the start ticket is for other inputs");
    }
    if ticket.starter.uid != own_uid() || ticket.starter.serve.is_some() {
        return bad("the start ticket is for another account or start");
    }
    // An unreadable ticket ledger is a refusal, never "unused" and never "issued".
    match journal.is_consumed(&ticket.issued_key()?) {
        Ok(true) => {}
        Ok(false) => return bad("no terminal start issued this start ticket"),
        Err(e) => return bad(&format!("the start ticket's issue could not be read: {e:#}")),
    }
    match journal.consume(&ticket.redeemed_key()) {
        Ok(true) => Ok(ticket.starter.clone()),
        Ok(false) => bad("this run's start ticket was already used"),
        Err(e) => bad(&format!("the start ticket's use could not be recorded: {e:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::tests::job;
    use std::fs;

    fn signed(j: &Job, id: &str, at: u64) -> Intent {
        Intent { id: id.into(), text: intent_text(j), signed_at: at, signer: APPROVER.into(), verifier: "external-signer".into(), closed: false }
    }

    // Test helpers. Production decides every start through `ops::start_plan`; these drive the same `admit`, with the
    // use read by the real `ops::sign_use` from this journal (its ledger and its use facts), to test the gate's
    // refusals one at a time.
    fn use_of(journal: &Journal, job: &Job, i: &Intent) -> Use {
        let snap = crate::fold::Snapshot::from_events(&journal.load().unwrap());
        crate::ops::sign_use(journal, &snap, job, i)
    }
    fn pick_as(job: &Job, intents: &[Intent], journal: &Journal, starter: &Starter, now: u64, mode: Mode, seats: Option<&[String]>) -> Result<Intent, Refusal> {
        first_admitted(intents, &mut |i: &Intent| admit(job, i, now, use_of(journal, job, i), seats, mode, starter))
    }
    fn pick(job: &Job, intents: &[Intent], journal: &Journal, starter: &Starter, now: u64, mode: Mode) -> Result<Intent, Refusal> {
        pick_as(job, intents, journal, starter, now, mode, None)
    }
    /// As a run uses a sign: pick it, then record the use; a sign already recorded is a replay.
    fn authorize(job: &Job, intents: &[Intent], journal: &Journal, starter: &Starter, now: u64, mode: Mode) -> Result<Intent, Refusal> {
        let i = pick(job, intents, journal, starter, now, mode)?;
        match journal.consume(&i.use_key(&job.id)) {
            Ok(true) => Ok(i),
            Ok(false) => Err(Refusal::Replay),
            Err(e) => panic!("the test journal could not record a use: {e:#}"),
        }
    }
    fn foreground_start_ticket(job: &Job, inputs: &std::collections::BTreeMap<String, String>, run_id: &str, intents: &[Intent], journal: &Journal, starter: &Starter, now: u64) -> Result<StartTicket, Refusal> {
        let i = pick(job, intents, journal, starter, now, Mode::Apply)?;
        issue_start_ticket(job, inputs, run_id, &i, journal, starter)
    }

    /// Show's read of a job as `ops::sign_state` builds it (each sign's named start, through `plan`), with the use given:
    /// for the wording of each state. Whether show and the real starts agree is tested in ops, on the entry points.
    fn sign_state(j: &Job, ins: &[Intent], used: &dyn Fn(&Intent) -> bool, seats: Option<&[String]>, now: u64) -> SignState {
        // A use in these tests is a run that started on the sign; `ops` tests a use with no recorded start.
        super::sign_state(
            ins,
            &|i: &Intent| {
                let (verb, starter) = named_start(j, i);
                plan(j, i, &verb, &starter, Use::of_ledger(used(i)), seats, now)
            },
            &|i: &Intent| if used(i) { Seen { started: Some(("run r1 started on it".into(), "t1".into())), taken_at: Some("t1".into()), dry_runs: 0 } } else { Seen::default() },
        )
    }

    #[test]
    fn a_signed_job_reads_signed_not_started_never_waiting_for_its_sign() {
        let j = job("0123456789ab", "t", None, false);
        let never = |_: &Intent| false;
        let st = |j: &Job, ins: &[Intent], used: &dyn Fn(&Intent) -> bool, now: u64| sign_state(j, ins, used, None, now);
        assert_eq!(st(&j, &[], &never, 1100), SignState::Unsigned);
        assert_eq!(st(&j, &[], &never, 1100).line(&j.id), "sign: not signed yet");
        let s = st(&j, &[signed(&j, "i1", 1000)], &never, 1100);
        assert_eq!(s.as_str(), "signed-not-started");
        let line = s.line(&j.id);
        assert!(line.contains("signed at 1970-01-01T00:16:40Z (intent i1, apply), not started"), "{line}");
        assert!(line.contains("it starts nothing") && line.contains("at a terminal runs `praxis run 0123456789ab --apply`"), "says what starts it: {line}");
        assert!(line.contains(&format!("holds until {}", crate::clock::iso(1000 + TTL_SECS))), "{line}");
        // Every state's line: none says the job waits for its sign.
        for now in [1100, 1000 + TTL_SECS + 5] {
            for used in [&never as &dyn Fn(&Intent) -> bool, &|i: &Intent| i.id == "i1"] {
                let l = st(&j, &[signed(&j, "i1", 1000)], used, now).line(&j.id);
                assert!(!l.to_lowercase().contains("waiting") && !l.to_lowercase().contains("waits"), "{l}");
            }
        }
        // Used by a run (the ledger, or a use synced from another node: `ops::sign_used`), inside or after the window.
        let used = |i: &Intent| i.id == "i1";
        for now in [1100, 1000 + TTL_SECS + 5] {
            assert_eq!(st(&j, &[signed(&j, "i1", 1000)], &used, now).as_str(), "used", "at {now}");
        }
        // Never used and the window closed: lapsed, and it says to sign again.
        let lapsed = st(&j, &[signed(&j, "i1", 1000)], &never, 1000 + TTL_SECS + 5);
        assert_eq!(lapsed.as_str(), "lapsed");
        assert!(lapsed.line(&j.id).contains("never started") && lapsed.line(&j.id).contains("Sign again"));
        // A sign for an older digest is signed, but cannot start this job: the run's own refusal says why.
        let mut stale = signed(&j, "i0", 1050);
        stale.text = stale.text.replace(&j.digest(), &"0".repeat(64));
        let s = st(&j, &[stale.clone()], &never, 1100);
        assert_eq!(s.as_str(), "does-not-hold");
        assert!(s.line(&j.id).contains("BIND-DIGEST"), "{}", s.line(&j.id));
        // A usable sign wins over a newer one that does not hold.
        assert_eq!(st(&j, &[stale, signed(&j, "i1", 1000)], &never, 1100).as_str(), "signed-not-started");
        // A serve start names the pass that starts it, not a terminal.
        let mut phone = j.clone();
        phone.manifest.start_on_sign = Some("phobos".into());
        let line = st(&phone, &[signed(&phone, "i2", 1000)], &never, 1100).line(&phone.id);
        assert!(line.contains("the serve-starts pass on phobos as uid") && !line.contains("terminal"), "{line}");
    }

    /// Codex on 66c9557 (approval.rs:448, 677–708): each state's words follow the record's Activities. "Used" only with a
    /// recorded start; a take with none says so; a sign only dry runs ran on says an apply has not started, in its
    /// window and after it lapsed; USE-UNKNOWN never says a run used it.
    #[test]
    fn sign_words_follow_the_recorded_activities() {
        let j = job("0123456789ab", "t", None, false);
        let at = |used: bool, seen: Seen, now: u64| {
            super::sign_state(
                &[signed(&j, "i1", 1000)],
                &|i: &Intent| {
                    let (verb, starter) = named_start(&j, i);
                    plan(&j, i, &verb, &starter, Use::of_ledger(used), None, now)
                },
                &|_: &Intent| seen.clone(),
            )
        };
        let late = 1000 + TTL_SECS + 5;
        let started = Seen { started: Some(("run r9 started on it".into(), "T2".into())), taken_at: Some("T1".into()), dry_runs: 0 };
        let s = at(true, started, 1100);
        assert_eq!(s.as_str(), "used");
        assert!(s.line(&j.id).contains("used: run r9 started on it at T2"), "{}", s.line(&j.id));
        let taken = Seen { started: None, taken_at: Some("T1".into()), dry_runs: 0 };
        for now in [1100, late] {
            let s = at(true, taken.clone(), now);
            assert_eq!(s.as_str(), "taken");
            assert!(s.line(&j.id).ends_with("; taken for a start at T1; no start is recorded on this machine") && !s.line(&j.id).contains("used"), "{}", s.line(&j.id));
        }
        let dry = Seen { started: None, taken_at: None, dry_runs: 2 };
        let s = at(false, dry.clone(), 1100);
        assert!(s.line(&j.id).contains("(intent i1, apply), dry runs only (2); an apply has not started."), "{}", s.line(&j.id));
        let s = at(false, dry, late);
        assert_eq!(s.as_str(), "lapsed");
        assert!(s.line(&j.id).contains("dry runs only (2); an apply has not started; the sign lapsed at") && !s.line(&j.id).contains("never started"), "{}", s.line(&j.id));
        let unknown = Refusal::UseUnknown.to_string();
        assert!(unknown.contains("cannot tell whether this sign was used") && !unknown.contains("a run of this job used"), "{unknown}");
    }

    /// Codex on e512fcb: a sign whose mode or start a run refuses read as signed-not-started (approval.rs:543).
    #[test]
    fn a_sign_a_run_would_refuse_for_its_mode_or_start_never_reads_signed_not_started() {
        let j = job("0123456789ab", "t", None, false);
        let never = |_: &Intent| false;
        for (from, to) in [("praxis-mode: apply", "praxis-mode: wet"), ("praxis-mode: apply\n", ""), ("praxis-start: ", "praxis-start: anyone "), ("praxis-start: ", "praxis-strt: ")] {
            let mut i = signed(&j, "i1", 1000);
            assert!(i.text.contains(from), "{from:?} in {}", i.text);
            i.text = i.text.replacen(from, to, 1);
            let s = sign_state(&j, &[i.clone()], &never, None, 1100);
            assert_eq!(s.as_str(), "does-not-hold", "{to:?}: {}", s.line(&j.id));
            assert!(s.line(&j.id).contains("MODE") || s.line(&j.id).contains("START"), "{}", s.line(&j.id));
        }
    }

    /// Codex on e512fcb: a dry sign advertised an apply start, and a hands step advertised `run` (approval.rs:564-566).
    #[test]
    fn a_dry_sign_never_names_an_apply_and_a_hands_step_names_resume() {
        let mut j = job("0123456789ab", "t", None, false);
        j.manifest.dry_mode = true;
        let never = |_: &Intent| false;
        let mut dry = signed(&j, "i1", 1000);
        dry.text = dry.text.replace("praxis-mode: apply", "praxis-mode: dry");
        let line = sign_state(&j, &[dry.clone()], &never, None, 1100).line(&j.id);
        assert!(line.contains("(intent i1, dry)") && line.contains("dry run only") && line.contains("`praxis run 0123456789ab` (dry)") && !line.contains("--apply"), "{line}");
        // Codex on 1b7c899 (approval.rs:640): a job with no dry mode never runs dry (`ops::check`), so its dry sign starts
        // nothing and show never names `praxis run` for it.
        let mut no_dry = j.clone();
        no_dry.manifest.dry_mode = false;
        let mut dry2 = signed(&no_dry, "i1", 1000);
        dry2.text = dry2.text.replace("praxis-mode: apply", "praxis-mode: dry");
        let s = sign_state(&no_dry, &[dry2], &never, None, 1100);
        assert_eq!(s.as_str(), "does-not-hold", "{}", s.line(&no_dry.id));
        assert!(s.line(&no_dry.id).contains("declares no dry mode") && !s.line(&no_dry.id).contains("praxis run"), "{}", s.line(&no_dry.id));
        let h = job("0123456789ac", "t", None, true);
        let line = sign_state(&h, &[signed(&h, "i2", 1000)], &never, None, 1100).line(&h.id);
        assert!(line.contains("`praxis resume 0123456789ac`") && !line.contains("praxis run"), "{line}");
        let mut hs = h.clone();
        hs.manifest.start_on_sign = Some("phobos".into());
        // A hands step signed for the serve pass: resume runs only at a terminal, so the gate refuses it; so does show.
        let s = sign_state(&hs, &[signed(&hs, "i3", 1000)], &never, None, 1100);
        assert_eq!(s.as_str(), "does-not-hold", "{}", s.line(&hs.id));
        assert!(s.line(&hs.id).contains("START") && !s.line(&hs.id).contains("praxis run"), "{}", s.line(&hs.id));
        // A dry sign on a serve job: the pass only applies, so the gate refuses it; so does show.
        let mut sv = j.clone();
        sv.manifest.start_on_sign = Some("phobos".into());
        let mut dry = signed(&sv, "i4", 1000);
        dry.text = dry.text.replace("praxis-mode: apply", "praxis-mode: dry");
        let s = sign_state(&sv, &[dry], &never, None, 1100);
        assert_eq!(s.as_str(), "does-not-hold", "{}", s.line(&sv.id));
        assert!(s.line(&sv.id).contains("MODE"), "{}", s.line(&sv.id));
    }

    /// Codex on e512fcb: a class seat's valid sign read as does-not-hold (approval.rs:542). Codex on 1b7c899 (ops.rs:361):
    /// a class seat's apply read as signed, yet `praxis run --apply` refuses it (its ticket counts no seats). The plan
    /// keeps today's behaviour: a seat's sign holds for the serve pass and a dry run, never for `run --apply`.
    #[test]
    fn a_class_seat_sign_reads_as_the_start_it_names_takes_it() {
        let mut j = job("0123456789ab", "t", None, false);
        j.manifest.dry_mode = true;
        let never = |_: &Intent| false;
        let seats = vec!["work-desktop".to_string()];
        let seat_sign = |j: &Job, mode: &str| {
            let mut s = signed(j, "i1", 1000);
            s.signer = "work-desktop".into();
            s.verifier = SEAT_VERIFIER.into();
            s.text = s.text.replace("praxis-mode: apply", mode);
            s
        };
        let apply = sign_state(&j, &[seat_sign(&j, "praxis-mode: apply")], &never, Some(&seats), 1100);
        assert_eq!(apply.as_str(), "does-not-hold", "run --apply counts no seats today: {}", apply.line(&j.id));
        assert!(apply.line(&j.id).contains("NOT-THE-PERSON") && !apply.line(&j.id).contains("--apply`"), "{}", apply.line(&j.id));
        assert_eq!(sign_state(&j, &[seat_sign(&j, "praxis-mode: dry")], &never, Some(&seats), 1100).as_str(), "signed-not-started");
        let mut sv = j.clone();
        sv.manifest.start_on_sign = Some("phobos".into());
        assert_eq!(sign_state(&sv, &[seat_sign(&sv, "praxis-mode: apply")], &never, Some(&seats), 1100).as_str(), "signed-not-started");
        // No class: the same sign holds nothing, as at the gate.
        assert_eq!(sign_state(&sv, &[seat_sign(&sv, "praxis-mode: apply")], &never, None, 1100).as_str(), "does-not-hold");
    }

    /// Codex on 1b7c899 (approval.rs:638): a serve line naming a node the job is not queued to start on read as signed,
    /// yet `serve-starts` there never looks at the job. Now the plan says no such start.
    #[test]
    fn a_serve_sign_for_a_node_the_job_does_not_start_on_never_reads_signed_not_started() {
        let never = |_: &Intent| false;
        let mut j = job("0123456789ab", "t", None, false);
        j.manifest.start_on_sign = Some("phobos".into());
        let mut other = signed(&j, "i1", 1000);
        other.text = other.text.replace("serve-starts on phobos", "serve-starts on planar");
        assert!(other.text.contains("serve-starts on planar"), "{}", other.text);
        let s = sign_state(&j, &[other.clone()], &never, None, 1100);
        assert_eq!(s.as_str(), "does-not-hold", "{}", s.line(&j.id));
        assert!(s.line(&j.id).contains("never starts job") && s.line(&j.id).contains("queued to start on phobos"), "{}", s.line(&j.id));
        // A job not queued to start on a sign at all: no serve pass starts it either.
        let mut t = j.clone();
        t.manifest.start_on_sign = None;
        let mut i = signed(&t, "i2", 1000);
        i.text = i.text.replacen("praxis-start: ", &format!("praxis-start: serve-starts on phobos as uid {}\npraxis-x: ", own_uid()), 1);
        assert_eq!(sign_state(&t, &[i], &never, None, 1100).as_str(), "does-not-hold");
    }

    /// The manifest review's "starts" row names the verb that starts the job, the same one its sign line names
    /// (Codex on 1b7c899, ops.rs:244: it said `praxis run` for a hands step).
    #[test]
    fn the_verb_for_a_job_is_resume_for_a_hands_step_and_serve_for_a_serve_job() {
        assert_eq!(Verb::for_job(&job("0123456789ab", "t", None, true)), Verb::Resume);
        let mut sv = job("0123456789ab", "t", None, false);
        assert_eq!(Verb::for_job(&sv), Verb::RunApply);
        sv.manifest.start_on_sign = Some("phobos".into());
        assert_eq!(Verb::for_job(&sv), Verb::Serve("phobos".into()));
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
    fn an_agent_signed_intent_on_a_bobby_class_job_is_refused_not_the_person() {
        let j = job("0123456789ab", "t", None, false);
        let mut agent_signed = signed(&j, "i1", 1000);
        agent_signed.signer = "work-desktop".into();
        agent_signed.verifier = SEAT_VERIFIER.into();
        // A bobby-class job: no seats named (no class covers it, or its class says approver: "bobby"). The
        // hub may have let the seat's own key sign, but the runner's own check still refuses it.
        assert_eq!(
            verify_as(&j, &agent_signed, 1100, false, None),
            Err(Refusal::NotThePerson { signer: "work-desktop".into(), verifier: SEAT_VERIFIER.into() }),
        );
        // Naming other seats does not widen it to this one either.
        assert_eq!(
            verify_as(&j, &agent_signed, 1100, false, Some(&["consultant".into()])),
            Err(Refusal::NotThePerson { signer: "work-desktop".into(), verifier: SEAT_VERIFIER.into() }),
        );
        // `verify` (every caller that has not been taught about classes) is exactly this, at its own name.
        assert_eq!(verify(&j, &agent_signed, 1100, false), Err(Refusal::NotThePerson { signer: "work-desktop".into(), verifier: SEAT_VERIFIER.into() }));
    }

    #[test]
    fn a_seat_named_by_the_jobs_class_may_sign_with_its_own_seat_key() {
        let j = job("0123456789ab", "t", None, false);
        let mut seat_signed = signed(&j, "i1", 1000);
        seat_signed.signer = "work-desktop".into();
        seat_signed.verifier = SEAT_VERIFIER.into();
        let seats = ["work-desktop".to_string(), "consultant".to_string()];
        assert_eq!(verify_as(&j, &seat_signed, 1100, false, Some(&seats)), Ok(()));
        // The seat's own key only: webauthn or external-signer from a seat does not count, the way bobby's does.
        let mut wrong_verifier = seat_signed.clone();
        wrong_verifier.verifier = "webauthn".into();
        assert_eq!(
            verify_as(&j, &wrong_verifier, 1100, false, Some(&seats)),
            Err(Refusal::NotThePerson { signer: "work-desktop".into(), verifier: "webauthn".into() }),
        );
        // pick_as/foreground_start_ticket_as thread the seats through too.
        let journal = Journal::open(tempfile::tempdir().unwrap().path()).unwrap();
        let starter = at_terminal();
        let mut with_start = seat_signed.clone();
        with_start.text = format!("{}\npraxis-start: {}", seat_signed.text, StartRule::for_job(&j).line());
        assert_eq!(pick_as(&j, &[with_start.clone()], &journal, &starter, 1100, Mode::Dry, Some(&seats)).map(|i| i.id), Ok("i1".into()));
        assert_eq!(pick_as(&j, &[with_start], &journal, &starter, 1100, Mode::Dry, None), Err(Refusal::NotThePerson { signer: "work-desktop".into(), verifier: SEAT_VERIFIER.into() }));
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
        assert!(!jr.used("i1"));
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
    fn a_detached_run_starts_on_the_ticket_its_terminal_start_issued_and_needs_no_terminal() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let intents = vec![signed(&j, "i1", 1000)];
        let inputs: std::collections::BTreeMap<String, String> = [("WHO".to_string(), "bobby".to_string())].into();
        let detached = Starter { uid: own_uid(), terminal: None, serve: None };
        // no terminal and no ticket: refused, as before
        assert!(matches!(authorize(&j, &intents, &jr, &detached, 1100, Mode::Apply), Err(Refusal::WrongStarter { .. })));
        // a start with no terminal cannot issue a ticket either
        assert!(matches!(foreground_start_ticket(&j, &inputs, "aaaaaaaaaaaa", &intents, &jr, &detached, 1100), Err(Refusal::WrongStarter { .. })));
        // at the terminal: the ticket is issued, nothing is used up yet
        let t = foreground_start_ticket(&j, &inputs, "aaaaaaaaaaaa", &intents, &jr, &at_terminal(), 1100).unwrap();
        assert_eq!((t.intent.as_str(), t.boundary.as_str(), t.digest.clone()), ("i1", "none", j.digest()));
        assert!(!jr.used(&intents[0].use_key(&j.id)));
        assert!(foreground_start_ticket(&j, &inputs, "aaaaaaaaaaaa", &intents, &jr, &at_terminal(), 1100).is_err(), "one ticket per run");
        // what the detached run may not start on: another run, a changed job or boundary, other inputs, a made-up ticket
        let refused = |t: &StartTicket, job: &Job, inputs: &std::collections::BTreeMap<String, String>, run: &str| matches!(starter_for_detached_run(t, job, inputs, run, &jr), Err(Refusal::Ticket(_)));
        assert!(refused(&t, &j, &inputs, "bbbbbbbbbbbb"));
        let mut changed = j.clone();
        changed.manifest.network = true;
        assert!(refused(&t, &changed, &inputs, "aaaaaaaaaaaa"));
        let mut wider = j.clone();
        wider.manifest.boundary = crate::model::Boundary::Session;
        assert!(refused(&t, &wider, &inputs, "aaaaaaaaaaaa"));
        assert!(refused(&t, &j, &std::collections::BTreeMap::new(), "aaaaaaaaaaaa"));
        let mut forged = t.clone();
        forged.starter.terminal = Some("/dev/ttys001".into());
        assert!(refused(&forged, &j, &inputs, "aaaaaaaaaaaa"), "a ticket no terminal start issued is refused");
        // the issued ticket: the run starts without a terminal of its own, and the signature is used once
        let starter = starter_for_detached_run(&t, &j, &inputs, "aaaaaaaaaaaa", &jr).unwrap();
        assert_eq!(starter, at_terminal());
        assert_eq!(authorize(&j, &intents, &jr, &starter, 1100, Mode::Apply).unwrap().id, "i1");
        assert!(refused(&t, &j, &inputs, "aaaaaaaaaaaa"), "a ticket starts one run once");
        assert!(Refusal::Ticket("x".into()).to_string().starts_with("START"));
    }

    #[test]
    fn a_ticket_refusal_escapes_a_hostile_run_id() {
        let d = tempfile::tempdir().unwrap();
        let journal = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let i = signed(&j, "i1", 1000);
        let starter = Starter { uid: own_uid(), terminal: Some("/dev/ttys009".into()), serve: None };
        let hostile = "r\u{202E}x\u{2067}y\u{00AD}z\u{2028}w\u{2029}v\nq";
        let e = issue_start_ticket(&j, &Default::default(), hostile, &i, &journal, &starter).unwrap_err().to_string();
        let raw = ['\u{202E}', '\u{2067}', '\u{00AD}', '\u{2028}', '\u{2029}', '\n'];
        assert!(!e.chars().any(|c| raw.contains(&c)), "{e:?}");
        assert!(e.contains("\\u{202E}") && e.contains("\\u{000A}"), "{e:?}");
        let np = Refusal::NotThePerson { signer: "a\u{202E}b".into(), verifier: "v".into() }.to_string();
        assert!(np.contains("\\u{202E}") && !np.contains('\u{202E}'), "{np:?}");
    }

    #[test]
    fn an_unreadable_ticket_ledger_refuses_the_detached_start() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let intents = vec![signed(&j, "i1", 1000)];
        let inputs: std::collections::BTreeMap<String, String> = [("WHO".to_string(), "bobby".to_string())].into();
        let t = foreground_start_ticket(&j, &inputs, "aaaaaaaaaaaa", &intents, &jr, &at_terminal(), 1100).unwrap();
        // the ledger directory becomes a file: every lookup under it fails with ENOTDIR, which is not "not found"
        fs::remove_dir_all(jr.dir().join("consumed")).unwrap();
        fs::write(jr.dir().join("consumed"), b"x").unwrap();
        match starter_for_detached_run(&t, &j, &inputs, "aaaaaaaaaaaa", &jr) {
            Err(Refusal::Ticket(why)) => {
                let why = why.to_string();
                assert!(why.contains("could not be read") && !why.contains("no terminal start issued"), "{why}");
            }
            other => panic!("an unreadable ledger must refuse, got {other:?}"),
        }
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
        assert!(!jr.used("i1"), "a refused start uses nothing up");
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
        for bad in ["serve-starts on phobos", "serve-starts on  as uid 501", "serve-starts on a b as uid 501", "serve-starts on me@phobos as uid 501", "serve-starts on phobos as uid x", "serve-starts on -x as uid 501", "node-serve on phobos as uid 501"] {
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

    /// What chitin keeps after Bobby signs a batch intent.
    fn batch_signed(b: &Batch, id: &str, at: u64) -> Intent {
        Intent { id: id.into(), text: batch_text(b), signed_at: at, signer: APPROVER.into(), verifier: "external-signer".into(), closed: false }
    }

    /// A job the sandbox bounds: the only kind a batch can hold (`widening::widenings`).
    fn safe(id: &str) -> Job {
        let mut j = job(id, "t", None, false);
        j.manifest.boundary = crate::model::Boundary::Sandbox;
        j
    }

    #[test]
    fn a_batch_of_safe_jobs_is_one_signature_and_each_runs_once() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path().join("j")).unwrap();
        let (a, b) = (safe("0123456789ab"), safe("ba9876543210"));
        let batch = Batch::of(&[a.clone(), b.clone(), a.clone()]).unwrap();
        assert_eq!(batch.jobs.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(), vec![a.id.as_str(), b.id.as_str()], "each job once, in the order asked");
        assert!(batch.left_out.is_empty());
        let i = batch_signed(&batch, "i1", 1000);
        // the text lists each job with its own digest, under one start line; it is not a single job's intent
        let t = &i.text;
        assert_eq!(t.lines().filter(|l| l.starts_with(BATCH_JOB)).count(), 2);
        for j in [&a, &b] {
            assert!(t.lines().any(|l| l == format!("{BATCH_JOB}{} sha256:{} {}", j.id, j.digest(), j.name)), "{t}");
        }
        assert_eq!(field(t, "praxis-start"), Some(format!("uid {} at a terminal", own_uid()).as_str()));
        assert_eq!((field(t, "praxis-job"), field(t, "praxis-digest")), (None, None));
        // the lines the sign page matches a batch link against: the link's batch id and digest, exactly
        let digest_line = format!("sha256:{}", batch.digest);
        assert_eq!((field(t, "praxis-batch-id"), field(t, "praxis-batch-digest")), (Some(batch.id.as_str()), Some(digest_line.as_str())));
        assert_eq!(batch_sign_url("https://sign.example/approve/", &batch).unwrap(), format!("https://sign.example/approve/?batch={}&digest={digest_line}", batch.id));
        assert!(t.starts_with("praxis-batch: 2 jobs, one signature; each runs once") && !t.contains("left out"), "{t}");
        // one signature starts each job once
        let me = at_terminal();
        assert_eq!(authorize(&a, &[i.clone()], &jr, &me, 1100, Mode::Apply).unwrap().id, "i1");
        assert_eq!(authorize(&b, &[i.clone()], &jr, &me, 1100, Mode::Apply).unwrap().id, "i1");
        assert_eq!(authorize(&a, &[i.clone()], &jr, &me, 1100, Mode::Apply), Err(Refusal::Replay));
        assert_eq!(authorize(&b, &[i.clone()], &jr, &me, 1100, Mode::Apply), Err(Refusal::Replay));
        assert_eq!((i.use_key(&a.id), signed(&a, "i9", 1000).use_key(&a.id)), (format!("i1_{}", a.id), "i9".to_string()), "a single intent is used up as before");
        // it covers only the jobs it lists, and only within the window
        let c = safe("cccccccccccc");
        assert_eq!(verify(&c, &i, 1100, false), Err(Refusal::WrongJob));
        assert!(matches!(verify(&a, &i, 1000 + TTL_SECS + 1, false), Err(Refusal::Expired { .. })));
        // chitin's record of it is found for each job it lists, and for no other
        let dir = d.path().join("chitin");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("i1.json"), serde_json::json!({"id":"aabbccddeeff","text":t,"signed":{"at":"2026-11-07T18:08:07Z","verifier":"webauthn"},"closed":null}).to_string()).unwrap();
        assert_eq!((find_intents(&dir, &a.id).unwrap().len(), find_intents(&dir, &b.id).unwrap().len(), find_intents(&dir, &c.id).unwrap().len()), (1, 1, 0));
        // the sign link names the batch and the digest of its job lines, nothing else
        let url = batch_sign_url("https://h/sign", &batch).unwrap();
        assert_eq!(url, format!("https://h/sign?batch={}&digest=sha256:{}", batch.id, batch.digest));
        assert_eq!(batch.id, batch.digest[..12]);
        assert_eq!(field(&batch_text_with(&batch, Some(&url)), "praxis-sign"), Some(url.as_str()));
        assert_ne!(Batch::of(&[a.clone()]).unwrap().digest, batch.digest, "another set of jobs is another batch");
    }

    #[test]
    fn a_job_whose_boundary_is_none_is_never_batched_and_is_signed_alone() {
        // none is undeclared, and undeclared is never safe: Batch::of leaves it out, and a batch text that lists it
        // anyway is refused for it, while its own signature still starts it.
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let a = safe("0123456789ab");
        let none = job("cccccccccccc", "t", None, false);
        assert_eq!(none.manifest.boundary, crate::model::Boundary::None);
        let batch = Batch::of(&[a.clone(), none.clone()]).unwrap();
        assert_eq!(batch.jobs.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(), vec![a.id.as_str()]);
        assert_eq!(batch.left_out.iter().map(|(j, r)| (j.id.as_str(), r.clone())).collect::<Vec<_>>(), vec![(none.id.as_str(), vec![Widening::Undeclared])]);
        assert!(Batch::of(&[none.clone()]).unwrap_err().starts_with("nothing to batch"), "a batch of it alone is refused");
        let i = batch_signed(&batch, "i1", 1000);
        let me = at_terminal();
        assert_eq!(authorize(&none, &[i.clone()], &jr, &me, 1100, Mode::Apply), Err(Refusal::WrongJob));
        let mut forged = i.clone();
        forged.text = format!("{}\n{BATCH_JOB}{} sha256:{} {}", i.text, none.id, none.digest(), none.name);
        let e = authorize(&none, &[forged], &jr, &me, 1100, Mode::Apply).unwrap_err();
        assert!(matches!(e, Refusal::Widening { .. }) && e.to_string().contains("boundary is none"), "{e}");
        assert_eq!(authorize(&none, &[signed(&none, "i2", 1000)], &jr, &me, 1100, Mode::Apply).unwrap().id, "i2", "alone, it is signed and starts");
    }

    #[test]
    fn a_changed_job_in_a_signed_batch_is_refused_while_the_others_still_run() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let (a, b) = (safe("0123456789ab"), safe("ba9876543210"));
        let i = batch_signed(&Batch::of(&[a.clone(), b.clone()]).unwrap(), "i1", 1000);
        let me = at_terminal();
        let mut swapped = b.clone();
        swapped.script_sha256 = Some("bb".repeat(32));
        let e = authorize(&swapped, &[i.clone()], &jr, &me, 1100, Mode::Apply).unwrap_err();
        assert!(matches!(e, Refusal::Mismatch { .. }) && e.to_string().starts_with("BIND-DIGEST"), "{e}");
        let mut widened = b.clone();
        widened.manifest.network = true;
        assert!(matches!(authorize(&widened, &[i.clone()], &jr, &me, 1100, Mode::Apply), Err(Refusal::Mismatch { .. })), "widened after signing: a new signature, alone");
        assert!(!jr.used(&i.use_key(&b.id)), "a refused job uses nothing up");
        assert_eq!(authorize(&a, &[i.clone()], &jr, &me, 1100, Mode::Apply).unwrap().id, "i1", "the unchanged job still runs");
        assert_eq!(authorize(&b, &[i.clone()], &jr, &me, 1100, Mode::Apply).unwrap().id, "i1", "and so does the one as it was signed");
    }

    #[test]
    fn a_widening_job_is_left_out_named_with_its_reason_and_needs_its_own_signature() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let a = safe("0123456789ab");
        let mut w = job("cccccccccccc", "t", None, false);
        w.manifest.agent = true;
        let batch = Batch::of(&[a.clone(), w.clone()]).unwrap();
        assert_eq!(batch.jobs.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(), vec![a.id.as_str()]);
        assert_eq!(batch.left_out.iter().map(|(j, r)| (j.id.as_str(), r.clone())).collect::<Vec<_>>(), vec![(w.id.as_str(), vec![Widening::Agent, Widening::Undeclared])]);
        let i = batch_signed(&batch, "i1", 1000);
        assert!(i.text.contains(&format!("\nleft out, signed alone:\n  {} {}: uses Bobby's key through his ssh agent; {}\n", w.id, w.name, Widening::Undeclared)), "{}", i.text);
        let me = at_terminal();
        assert_eq!(authorize(&w, &[i.clone()], &jr, &me, 1100, Mode::Apply), Err(Refusal::WrongJob), "named as left out is not signed");
        // a batch text that lists it anyway (made by hand) is refused: the rule is read from the job's own fields
        let mut forged = i.clone();
        forged.text = format!("{}\n{BATCH_JOB}{} sha256:{} {}", i.text, w.id, w.digest(), w.name);
        let e = authorize(&w, &[forged], &jr, &me, 1100, Mode::Apply).unwrap_err();
        assert!(matches!(e, Refusal::Widening { .. }) && e.to_string().starts_with("WIDENING") && e.to_string().contains("ssh agent"), "{e}");
        assert!(!jr.used(&format!("i1_{}", w.id)));
        // its own signature, alone, starts it; the safe job runs on the batch
        assert_eq!(authorize(&w, &[signed(&w, "i2", 1000)], &jr, &me, 1100, Mode::Apply).unwrap().id, "i2");
        assert_eq!(authorize(&a, &[i.clone()], &jr, &me, 1100, Mode::Apply).unwrap().id, "i1");
        // nothing in a left-out job can add a job line to the text he signs
        let mut sly = job("dddddddddddd", "t", None, false);
        sly.manifest.mounts = vec![crate::model::Mount { path: format!("/x/hooks/\n{BATCH_JOB}eeeeeeeeeeee sha256:{} x", a.digest()), rw: true }];
        let t = batch_text(&Batch::of(&[a.clone(), sly]).unwrap());
        assert_eq!(t.lines().filter(|l| l.starts_with(BATCH_JOB)).count(), 1, "{t}");
        assert!(batch_digests(&t, "eeeeeeeeeeee").is_empty() && t.contains("may change enforcement hooks"), "{t}");
    }

    #[test]
    fn a_batch_of_widenings_alone_is_refused() {
        let mut w = job("cccccccccccc", "t", None, false);
        w.manifest.network = true;
        let e = Batch::of(&[w.clone()]).unwrap_err();
        assert!(e.starts_with("nothing to batch") && e.contains("signed alone") && e.contains("queue it alone") && e.contains(&format!("{} {}: reaches the network", w.id, w.name)), "{e}");
        assert!(Batch::of(&[]).is_err());
        // the safe jobs of one batch come from one seat and start one way
        let a = safe("0123456789ab");
        let mut other_seat = safe("ba9876543210");
        other_seat.asker = "seat-b".into();
        assert!(Batch::of(&[a.clone(), other_seat]).unwrap_err().contains("one seat"));
        let mut phone = safe("ba9876543210");
        phone.manifest.start_on_sign = Some("phobos".into());
        assert!(Batch::of(&[a.clone(), phone]).unwrap_err().contains("started one way"));
    }

    #[test]
    fn reads_chitins_job_files_and_skips_junk() {
        let d = tempfile::tempdir().unwrap();
        let j = job("0123456789ab", "t", None, false);
        let good = serde_json::json!({"id":"aabbccddeeff","as":"bobby","to":"seat-a","text":intent_text(&j),"signed":{"at":"2026-11-07T18:08:07.165Z","verifier":"webauthn"},"delivery":{"outcome":"written"},"closed":null});
        fs::write(d.path().join("aabbccddeeff.json"), good.to_string()).unwrap();
        fs::write(d.path().join("junk.json"), "not json").unwrap();
        fs::write(d.path().join("other.json"), serde_json::json!({"id":"112233445566","text":"praxis-job: ffffffffffff","signed":{"at":"2026-11-07T18:08:07Z"}}).to_string()).unwrap();
        let v = find_intents(d.path(), "0123456789ab").unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].id.as_str(), v[0].signed_at, v[0].signer.as_str(), v[0].verifier.as_str(), v[0].closed), ("aabbccddeeff", 1_794_074_887, "bobby", "webauthn", false));
        assert!(find_intents(&d.path().join("missing"), "0123456789ab").unwrap().is_empty());
    }

    /// Codex on praxis#59 66c9557 (approval.rs:517–523): a read error in the intents folder was "nothing signed". Now
    /// only a missing folder reads as nothing signed; a folder that cannot be read, or an intent file that cannot be
    /// read, is `Refusal::Unreadable`, and `pick` and `authorize` refuse on it and use nothing up.
    #[test]
    fn an_unreadable_intents_folder_or_file_is_a_refusal_not_nothing_signed() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let not_a_dir = d.path().join("jobs");
        fs::write(&not_a_dir, b"a file where the folder should be").unwrap();
        let e = find_intents(&not_a_dir, "0123456789ab").unwrap_err();
        assert!(matches!(e, Refusal::Unreadable(_)) && e.to_string().starts_with("UNREADABLE: chitin's signed intents"), "{e}");
        let dir = d.path().join("jobs2");
        fs::create_dir(&dir).unwrap();
        let locked = dir.join("aabbccddeeff.json");
        fs::write(&locked, b"{}").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads a mode-000 file; CI's build user does not. The folder case above holds either way.
        if fs::read(&locked).is_err() {
            let e = find_intents(&dir, "0123456789ab").unwrap_err();
            assert!(matches!(e, Refusal::Unreadable(_)) && e.to_string().contains("aabbccddeeff.json"), "{e}");
        }
    }

    /// The used-sign ledger: a read error is never "unused", so `pick` and `authorize` refuse
    /// (UNREADABLE) a sign whose use cannot be read (before, `exists()` said false and the sign read as unused).
    #[test]
    fn an_unreadable_used_sign_ledger_refuses_the_start() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let i = vec![Intent { id: "i1".into(), text: intent_text(&j), signed_at: 1000, signer: APPROVER.into(), verifier: "external-signer".into(), closed: false }];
        let me = at_terminal();
        assert!(pick(&j, &i, &jr, &me, 1100, Mode::Apply).is_ok(), "readable: the sign holds");
        fs::remove_dir_all(d.path().join("consumed")).unwrap();
        fs::write(d.path().join("consumed"), b"not a dir").unwrap();
        for e in [pick(&j, &i, &jr, &me, 1100, Mode::Apply).unwrap_err(), authorize(&j, &i, &jr, &me, 1100, Mode::Apply).unwrap_err()] {
            // The ledger is read through `ops::sign_use`: the refusal names the read error and asks for no new sign.
            let line = e.to_string();
            assert!(matches!(e, Refusal::Unreadable(_)) && line.starts_with("UNREADABLE: cannot tell whether approval i1 was used") && !line.contains("sign again"), "{line}");
        }
        // The read error comes first: a sign past its window says so too, not "expired, sign again".
        let e = pick(&j, &i, &jr, &me, 1000 + TTL_SECS + 60, Mode::Apply).unwrap_err();
        assert!(matches!(e, Refusal::Unreadable(_)), "{e}");
    }
}
