//! Binding a chitin approval to a job. `praxis queue` asks chitin to put an intent in front of Bobby
//! whose text carries `praxis-job: <id>` and `praxis-digest: sha256:<hex>`. When he signs it (Touch ID),
//! chitin keeps it as a job file. `praxis run` finds that signed text, recomputes the digest from the
//! stored job, and refuses on any mismatch (break-glass 2026-11-07: "the approved text must carry the
//! digest, and praxis refuses a mismatch"). Single use is praxis's own ledger (`Journal::consume`).
use crate::clock;
use crate::journal::Journal;
use crate::model::{Job, Mode};
use serde_json::Value;
use std::fmt;
use std::path::Path;

/// How long after signing a run may start.
pub const TTL_SECS: u64 = 600;

/// How far ahead of this machine's clock a signing time may be. chitin and praxis run on the same machine, so
/// anything beyond a small slip is a wrong clock or a made-up time, and neither should widen the window.
pub const SKEW_SECS: u64 = 60;

/// The text the intent carries. Short, plain, one fact per line: Bobby reads it on the sign page.
/// The name line is there so chitin's job record (which keeps this text) carries the job's name; the name is
/// pattern-checked, so it cannot add a line, and it is inside the digest, so the signature binds it.
pub fn intent_text(job: &Job) -> String {
    intent_text_for(job, Mode::Apply)
}

/// The signed text for one mode. `praxis-mode: apply` lets the job do its effect; `praxis-mode: dry` lets it
/// only run dry. The mode is its own line, ahead of the title, so a title cannot supply it.
pub fn intent_text_for(job: &Job, mode: Mode) -> String {
    let name = if job.name.is_empty() { String::new() } else { format!("\npraxis-name: {}", job.name) };
    format!("praxis-job: {}\npraxis-digest: sha256:{}\npraxis-mode: {}\npraxis-boundary: {}{name}\npraxis: {}", job.id, job.digest(), mode.as_str(), job.manifest.boundary.as_str(), one_line(&job.title))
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
pub fn pick(job: &Job, intents: &[Intent], journal: &Journal, now: u64, mode: Mode) -> Result<Intent, Refusal> {
    let mut first_err = None;
    for i in intents {
        match verify(job, i, now, journal.is_consumed(&i.id)).and_then(|_| mode_ok(i, mode)) {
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
pub fn authorize(job: &Job, intents: &[Intent], journal: &Journal, now: u64, mode: Mode) -> Result<Intent, Refusal> {
    let mut first_err = None;
    for i in intents {
        match verify(job, i, now, journal.is_consumed(&i.id)).and_then(|_| mode_ok(i, mode)) {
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

    #[test]
    fn an_apply_does_not_ride_on_a_dry_signature() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let at = |text: String| Intent { id: "i1".into(), text, signed_at: 1000, signer: APPROVER.into(), verifier: "external-signer".into(), closed: false };
        let dry = vec![at(intent_text_for(&j, Mode::Dry))];
        let e = pick(&j, &dry, &jr, 1100, Mode::Apply).unwrap_err();
        assert!(matches!(e, Refusal::WrongMode { .. }) && e.to_string().starts_with("MODE"), "{e}");
        assert_eq!(authorize(&j, &dry, &jr, 1100, Mode::Apply).unwrap_err(), e, "and nothing is used up trying");
        assert!(!jr.is_consumed("i1"));
        assert_eq!(pick(&j, &dry, &jr, 1100, Mode::Dry).unwrap().id, "i1", "a dry signature covers a dry run");
        let apply = vec![at(intent_text(&j))];
        assert_eq!(field(&apply[0].text, "praxis-mode"), Some("apply"));
        assert!(pick(&j, &apply, &jr, 1100, Mode::Dry).is_ok() && pick(&j, &apply, &jr, 1100, Mode::Apply).is_ok(), "an apply signature covers both");
        // text signed before modes existed, or a title that tries to supply one, covers neither
        let old = vec![at(format!("praxis-job: {}\npraxis-digest: sha256:{}", j.id, j.digest()))];
        assert!(matches!(pick(&j, &old, &jr, 1100, Mode::Apply), Err(Refusal::WrongMode { .. })));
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
        assert_eq!(authorize(&j, &intents, &jr, 1100, Mode::Apply).unwrap().id, "i1");
        assert_eq!(authorize(&j, &intents, &jr, 1100, Mode::Apply), Err(Refusal::Replay));
        assert_eq!(authorize(&j, &[], &jr, 1100, Mode::Apply), Err(Refusal::NoApproval));
        // a newer signing works even though the older one was used
        let two = vec![signed(&j, "i2", 1050), signed(&j, "i1", 1000)];
        assert_eq!(authorize(&j, &two, &jr, 1100, Mode::Apply).unwrap().id, "i2");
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
