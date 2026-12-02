//! Binding a chitin approval to a job. `praxis queue` asks chitin to put an intent in front of Bobby
//! whose text carries `praxis-job: <id>` and `praxis-digest: sha256:<hex>`. When he signs it (Touch ID),
//! chitin keeps it as a job file. `praxis run` finds that signed text, recomputes the digest from the
//! stored job, and refuses on any mismatch (break-glass 2026-11-07: "the approved text must carry the
//! digest, and praxis refuses a mismatch"). Single use is praxis's own ledger (`Journal::consume`).
use crate::clock;
use crate::journal::Journal;
use crate::model::Job;
use serde_json::Value;
use std::fmt;
use std::path::Path;

/// How long after signing a run may start.
pub const TTL_SECS: u64 = 600;

/// The text the intent carries. Short, plain, one fact per line: Bobby reads it on the sign page.
pub fn intent_text(job: &Job) -> String {
    format!("praxis-job: {}\npraxis-digest: sha256:{}\npraxis-boundary: {}\npraxis: {}", job.id, job.digest(), job.manifest.boundary.as_str(), one_line(&job.title))
}

fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(120).collect()
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Intent {
    pub id: String,
    pub text: String,
    pub signed_at: u64,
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
    Replay,
    Closed,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NoApproval => write!(f, "NOT-APPROVED: nothing signed for this job; approve it first"),
            Refusal::WrongJob => write!(f, "BIND-JOB: the signed text names a different job"),
            Refusal::MissingDigest => write!(f, "BIND-DIGEST: the signed text carries no praxis-digest"),
            Refusal::Mismatch { signed, now } => write!(f, "BIND-DIGEST: the job changed since it was signed (signed sha256:{signed}, now sha256:{now}); review and sign again"),
            Refusal::Expired { signed_at, now } => write!(f, "EXPIRED: signed {}s ago, the window is {}s", now.saturating_sub(*signed_at), TTL_SECS),
            Refusal::Replay => write!(f, "REPLAY: this approval was already used"),
            Refusal::Closed => write!(f, "CLOSED: the approval was closed"),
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
    let signed = field(&intent.text, "praxis-digest").and_then(|d| d.strip_prefix("sha256:")).ok_or(Refusal::MissingDigest)?;
    let current = job.digest();
    if signed != current {
        return Err(Refusal::Mismatch { signed: signed.to_string(), now: current });
    }
    if intent.closed {
        return Err(Refusal::Closed);
    }
    if now > intent.signed_at + TTL_SECS {
        return Err(Refusal::Expired { signed_at: intent.signed_at, now });
    }
    if consumed {
        return Err(Refusal::Replay);
    }
    Ok(())
}

/// Reads chitin's signed intents (`$STATE/chitin/jobs/<id>.json`, src/jobs.ts `Job`) that name this job,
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
                verifier: signed.get("verifier").and_then(Value::as_str).unwrap_or("unknown").to_string(),
                closed: j.get("closed").map_or(false, |c| !c.is_null()),
                text,
            })
        })
        .collect();
    v.sort_by(|a, b| b.signed_at.cmp(&a.signed_at).then(a.id.cmp(&b.id)));
    v
}

/// Reads the approvals delivered to praxis's own chitin inbox (`$STATE/chitin/inbox/<title>.jsonl`, one message per
/// line). The installed chitin keeps no signed-jobs store: approving a queued intent (passkey on the Basis sign page, or
/// Touch ID through `chitin approve`) SENDS it, signed as the signer, to its recipient; the router verifies the signature
/// and the recipient's `chitin inbox serve` appends it here. Only lines `from` the signer count, and the line's `ts` is
/// the signing time. Trust is the same as the jobs dir: a file this uid can write. Junk lines are skipped, never trusted.
pub fn find_inbox_intents(inbox: &Path, signer: &str, job_id: &str) -> Vec<Intent> {
    let Ok(body) = std::fs::read_to_string(inbox) else { return vec![] };
    let mut v: Vec<Intent> = body
        .lines()
        .filter_map(|l| {
            let j: Value = serde_json::from_str(l).ok()?;
            // A relayed record (`via`, a bridge hop) is not the signer's own frame here: refused, as home's approvals ledger does.
            if j.get("from")?.as_str()? != signer || j.get("via").map_or(false, |v| !v.is_null()) {
                return None;
            }
            let text = j.get("text")?.as_str()?.to_string();
            field(&text, "praxis-job").filter(|id| *id == job_id)?;
            Some(Intent { id: j.get("msg_id")?.as_str()?.to_string(), signed_at: clock::parse_iso(j.get("ts")?.as_str()?)?, verifier: format!("chitin-inbox:{signer}"), closed: false, text })
        })
        .collect();
    v.sort_by(|a, b| b.signed_at.cmp(&a.signed_at).then(a.id.cmp(&b.id)));
    v
}

/// The approval a run would use, without using it up. Err is the newest intent's refusal.
pub fn pick(job: &Job, intents: &[Intent], journal: &Journal, now: u64) -> Result<Intent, Refusal> {
    let mut first_err = None;
    for i in intents {
        match verify(job, i, now, journal.is_consumed(&i.id)) {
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
pub fn authorize(job: &Job, intents: &[Intent], journal: &Journal, now: u64) -> Result<Intent, Refusal> {
    let mut first_err = None;
    for i in intents {
        match verify(job, i, now, journal.is_consumed(&i.id)) {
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
        Intent { id: id.into(), text: intent_text(j), signed_at: at, verifier: "touchid".into(), closed: false }
    }

    #[test]
    fn a_matching_fresh_unused_approval_passes() {
        let j = job("0123456789ab", "t", None, false);
        assert_eq!(verify(&j, &signed(&j, "i1", 1000), 1100, false), Ok(()));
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
    fn a_title_cannot_forge_the_digest_line() {
        // The text is built from fields; a newline in the title is flattened, so it cannot add a second praxis-digest.
        let mut j = job("0123456789ab", "t", None, false);
        j.title = "x\npraxis-digest: sha256:deadbeef".into();
        let t = intent_text(&j);
        assert_eq!(t.lines().filter(|l| l.starts_with("praxis-digest:")).count(), 1);
        assert_eq!(field(&t, "praxis-digest"), Some(format!("sha256:{}", j.digest()).as_str()));
    }

    #[test]
    fn authorize_consumes_once() {
        let d = tempfile::tempdir().unwrap();
        let jr = Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let intents = vec![signed(&j, "i1", 1000)];
        assert_eq!(authorize(&j, &intents, &jr, 1100).unwrap().id, "i1");
        assert_eq!(authorize(&j, &intents, &jr, 1100), Err(Refusal::Replay));
        assert_eq!(authorize(&j, &[], &jr, 1100), Err(Refusal::NoApproval));
        // a newer signing works even though the older one was used
        let two = vec![signed(&j, "i2", 1050), signed(&j, "i1", 1000)];
        assert_eq!(authorize(&j, &two, &jr, 1100).unwrap().id, "i2");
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
        assert_eq!((v[0].id.as_str(), v[0].signed_at, v[0].verifier.as_str(), v[0].closed), ("aabbccddeeff", 1_794_074_887, "webauthn", false));
        assert!(find_intents(&d.path().join("missing"), "0123456789ab").is_empty());
    }

    #[test]
    fn reads_the_inbox_and_counts_only_the_signer() {
        let d = tempfile::tempdir().unwrap();
        let j = job("0123456789ab", "t", None, false);
        let line = |from: &str, id: &str, ts: &str, text: &str| serde_json::json!({"ts":ts,"msg_id":id,"from":from,"to":"praxis","text":text}).to_string();
        let body = [
            line("bobby", "m-old", "2026-11-07T18:00:00.000Z", &intent_text(&j)),
            "not json".to_string(),
            line("seat-a", "m-forged", "2026-11-07T18:09:00.000Z", &intent_text(&j)),
            line("bobby", "m-other", "2026-11-07T18:09:30.000Z", "praxis-job: ffffffffffff"),
            serde_json::json!({"ts":"2026-11-07T18:09:40.000Z","msg_id":"m-relayed","from":"bobby","via":"orthrus","to":"praxis","text":intent_text(&j)}).to_string(),
            line("bobby", "m-new", "2026-11-07T18:08:07.165Z", &intent_text(&j)),
        ]
        .join("\n");
        let f = d.path().join("praxis.jsonl");
        fs::write(&f, body).unwrap();
        let v = find_inbox_intents(&f, "bobby", "0123456789ab");
        assert_eq!(v.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), ["m-new", "m-old"], "newest first; another sender, another job and a relayed frame are not approvals");
        assert_eq!((v[0].signed_at, v[0].verifier.as_str(), v[0].closed), (1_794_074_887, "chitin-inbox:bobby", false));
        assert_eq!(verify(&j, &v[0], 1_794_074_887 + 60, false), Ok(()));
        assert!(find_inbox_intents(&d.path().join("missing.jsonl"), "bobby", "0123456789ab").is_empty());
    }
}
