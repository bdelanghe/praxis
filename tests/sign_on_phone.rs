//! End to end through the real binary: a job queued to start on signing gets an https sign link, the text Bobby
//! signs names this node's serve pass as its start, and `praxis serve-starts` starts it once when his signature
//! lands in chitin's jobs dir. No network: the sign page is never fetched, and the signature is a file the test writes.
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_praxis");
const BASE: &str = "https://sign.example.ts.net/sign";

fn praxis(home: &Path, extra: &[(&str, &str)], args: &[&str]) -> Output {
    let mut c = Command::new(BIN);
    c.args(args).env_clear().env("PATH", "/usr/bin:/bin").env("HOME", home).env("PRAXIS_STATE", home.join("state")).env("PRAXIS_NODE", "phobos");
    for (k, v) in extra {
        c.env(k, v);
    }
    c.output().unwrap()
}

/// The job-name spec where praxis looks by default ($HOME/.local/state/fleet-decisions). Written by the test with
/// only the fields praxis reads; it is not a copy of the shared file.
fn name_spec(home: &Path) {
    let dir = home.join(".local/state/fleet-decisions");
    fs::create_dir_all(&dir).unwrap();
    let spec = serde_json::json!({ "$id": "fleet:job-name/1", "pattern": "^[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9-]*)*$", "maxLength": 64, "x-declare": { "line": "^# job: ([^ ]+) *$", "declareWithinLines": 20 }, "x-unique": true, "x-oneLivePerName": true });
    fs::write(dir.join("job-name.spec.json"), spec.to_string()).unwrap();
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn a_job_signed_from_the_https_link_is_started_once_by_serve_starts() {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    let chitin = t.path().join("chitin-jobs");
    fs::create_dir_all(&chitin).unwrap();
    name_spec(&home);
    let script = t.path().join("job.sh");
    fs::write(&script, "echo from-the-phone\n").unwrap();
    let chitin_s = chitin.to_string_lossy().to_string();
    let env = [("PRAXIS_SIGN_URL_BASE", BASE), ("PRAXIS_CHITIN_JOBS", chitin_s.as_str()), ("PRAXIS_INTERPRETER", "/bin/sh"), ("PRAXIS_NO_SECRETS", "1")];

    let q = praxis(&home, &env, &["queue", "--json", "--name", "phone/job", "--title", "from the phone", "--why", "because", "--asker", "seat-a", "--kind", "legacy-script", "--boundary", "session", "--reason", "test", "--effect", "prints a line", "--undo", "nothing to undo", "--start-on-sign", "phobos", "--no-chitin", script.to_str().unwrap()]);
    assert!(q.status.success(), "{}", text(&q));
    let qv: serde_json::Value = serde_json::from_slice(&q.stdout).unwrap();
    let (id, digest) = (qv["id"].as_str().unwrap().to_string(), qv["digest"].as_str().unwrap().to_string());
    let link = format!("{BASE}?job={id}&digest=sha256:{digest}");
    assert_eq!(qv["sign_url"], link.as_str(), "{qv}");
    assert_eq!(qv["link"], format!("praxis://job/{id}").as_str(), "the praxis:// link stays");

    // the review shows the link and who starts it; with no base there is no link, and it says so
    let shown = praxis(&home, &env, &["show", &id]);
    assert!(text(&shown).contains(&format!("sign: {link}")) && text(&shown).contains("praxis serve-starts on phobos starts it"), "{}", text(&shown));
    let bare = praxis(&home, &[], &["show", &id]);
    assert!(bare.status.success() && text(&bare).contains("no sign link: PRAXIS_SIGN_URL_BASE is not set"), "{}", text(&bare));

    // nothing signed yet: a look starts nothing and says it waits
    let look = praxis(&home, &env, &["serve-starts", "--no-report"]);
    assert!(look.status.success() && text(&look).contains(&format!("left {id}: NOT-APPROVED")) && !text(&look).contains("from-the-phone"), "{}", text(&look));

    // Bobby signs on his phone: chitin keeps the text it showed him
    let job: praxis::model::Job = serde_json::from_value(serde_json::from_slice::<serde_json::Value>(&praxis(&home, &env, &["show", &id, "--json"]).stdout).unwrap()["job"].clone()).unwrap();
    let signed_text = praxis::approval::intent_text_with(&job, praxis::model::Mode::Apply, Some(&link));
    assert!(signed_text.contains(&format!("praxis-start: serve-starts on phobos as uid {}", praxis::approval::own_uid())) && signed_text.contains(&format!("praxis-sign: {link}")), "{signed_text}");
    let approval = serde_json::json!({ "id": "aabbccddeeff", "as": "bobby", "to": "seat-a", "text": signed_text, "signed": { "at": praxis::clock::iso(praxis::clock::now_secs()), "verifier": "webauthn" }, "delivery": { "outcome": "written" }, "closed": null });
    fs::write(chitin.join("aabbccddeeff.json"), approval.to_string()).unwrap();

    // a plain `praxis run --apply` cannot use an approval signed for the serve pass
    let run = praxis(&home, &env, &["run", &id, "--apply", "--no-report"]);
    assert!(!run.status.success() && text(&run).contains("START") && !text(&run).contains("from-the-phone"), "{}", text(&run));

    let look = praxis(&home, &env, &["serve-starts", "--no-report"]);
    assert!(look.status.success(), "{}", text(&look));
    assert!(String::from_utf8_lossy(&look.stdout).contains("from-the-phone") && text(&look).contains(&format!("started {id}")), "{}", text(&look));
    let again = praxis(&home, &env, &["serve-starts", "--no-report"]);
    assert!(again.status.success() && text(&again).contains("started 0, left 0") && !text(&again).contains("from-the-phone"), "{}", text(&again));

    let v: serde_json::Value = serde_json::from_slice(&praxis(&home, &env, &["show", &id, "--json"]).stdout).unwrap();
    assert_eq!(v["state"], "done", "{v}");
    assert_eq!(v["runs"].as_array().unwrap().iter().filter(|r| r["exit"] == 0).count(), 1, "exactly one execution: {v}");
}
