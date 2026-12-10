//! The in-job verbs run as a job runs them: the praxis binary, a stub `gh` on PATH that records every call, and
//! PRAXIS_WAIT_SCALE=0 so a minute's wait takes no time (the log still says 60 s). Nothing here uses the network.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

/// A stub GitHub answering from files in its state dir; every call is appended to `calls`.
/// - `limited`: this many calls in a row are refused for the rate limit before GitHub answers.
/// - `fail_write`: `pr merge` answers with an error; `merges_anyway` makes that error come after the merge.
/// - `state`: what `pr view` answers (a merge that goes through makes it MERGED); `unreadable`: `pr view` fails.
/// - `reviews`: what the reviews read answers (a POST adds one); `pr`: what `pr list` answers (`pr create` sets it).
///   The stub does not filter by login or head; it stands for GitHub after gh's --jq.
const GH: &str = r#"#!/bin/sh
s="$STUB_STATE"
n=$(cat "$s/count" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$s/count"
echo "$*" >> "$s/calls"
if [ "$n" -le "$(cat "$s/limited" 2>/dev/null || echo 0)" ]; then
  echo "HTTP 403: API rate limit exceeded for user ID 1. (https://docs.github.com/rest/overview/rate-limits-for-the-rest-api)" >&2
  exit 1
fi
case "$*" in
  "pr merge"*)
    if [ -f "$s/fail_write" ]; then
      [ -f "$s/merges_anyway" ] && echo MERGED > "$s/state"
      echo "HTTP 502: Bad Gateway (https://api.github.com/graphql)" >&2
      exit 1
    fi
    echo MERGED > "$s/state"; echo "merged"; exit 0 ;;
  "pr view"*)
    [ -f "$s/unreadable" ] && { echo "HTTP 500: Internal Server Error" >&2; exit 1; }
    cat "$s/state" 2>/dev/null || echo OPEN; exit 0 ;;
  "api --paginate repos/o/r/pulls/7/reviews"*) cat "$s/reviews" 2>/dev/null; exit 0 ;;
  "api -X POST repos/o/r/pulls/7/reviews"*) echo "https://github.com/o/r/pull/7#pullrequestreview-1" >> "$s/reviews"; echo '{"id":1}'; exit 0 ;;
  "pr list"*) cat "$s/pr" 2>/dev/null; exit 0 ;;
  "pr create"*) echo "https://github.com/o/r/pull/8" > "$s/pr"; cat "$s/pr"; exit 0 ;;
esac
printf 'answer\n\n'
"#;

struct Gh {
    dir: tempfile::TempDir,
}

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Gh {
    fn new() -> Gh {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("bin")).unwrap();
        fs::create_dir_all(dir.path().join("state")).unwrap();
        let p = dir.path().join("bin/gh");
        fs::write(&p, GH).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        Gh { dir }
    }
    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }
    fn set(&self, name: &str, value: &str) -> &Gh {
        fs::write(self.state().join(name), value).unwrap();
        self
    }
    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.state().join("calls")).unwrap_or_default().lines().map(String::from).collect()
    }
    /// `praxis <args>` with the stub first on PATH.
    fn praxis(&self, args: &[&str]) -> Out {
        let path = format!("{}:{}", self.dir.path().join("bin").display(), std::env::var("PATH").unwrap_or_default());
        let o = Command::new(env!("CARGO_BIN_EXE_praxis")).args(args).env("PATH", path).env("STUB_STATE", self.state()).env("PRAXIS_WAIT_SCALE", "0").output().expect("praxis runs");
        Out { code: o.status.code(), stdout: String::from_utf8_lossy(&o.stdout).into(), stderr: String::from_utf8_lossy(&o.stderr).into() }
    }
}

#[test]
fn praxis_gh_waits_out_the_rate_limit_and_passes_the_answer_through() {
    let gh = Gh::new();
    gh.set("limited", "2");
    let o = gh.praxis(&["gh", "--", "pr", "view", "7", "--repo", "o/r", "--json", "state", "--jq", ".state"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(o.stdout, "OPEN\n", "only GitHub's answer is on stdout");
    assert_eq!(gh.calls(), vec!["pr view 7 --repo o/r --json state --jq .state"; 3], "gh's own --json reaches gh");
    let waits: Vec<&str> = o.stderr.lines().collect();
    assert_eq!(waits.len(), 2, "{}", o.stderr);
    assert!(waits[0].starts_with("praxis: waiting: GitHub's rate limit refused gh pr view (HTTP 403: API rate limit exceeded"), "{}", waits[0]);
    assert!(waits[0].contains("; retry 1 of 30; next look in 60 s (at ") && waits[1].contains("; retry 2 of 30; "), "{}", o.stderr);
}

#[test]
fn praxis_gh_gives_up_with_75_and_says_nothing_changed() {
    let gh = Gh::new();
    gh.set("limited", "1000");
    let o = gh.praxis(&["gh", "--", "api", "user"]);
    assert_eq!((o.code, o.stdout.as_str()), (Some(75), ""), "{}", o.stderr);
    assert_eq!(gh.calls().len(), 31);
    assert!(o.stderr.ends_with("praxis: gave up on gh api user: GitHub's rate limit refused it 31 times over 30 minutes; this call changed nothing\n"), "{}", o.stderr);
}

#[test]
fn praxis_gh_write_reads_githubs_state_before_calling_an_error_a_failure() {
    let gh = Gh::new();
    gh.set("fail_write", "").set("merges_anyway", "");
    let o = gh.praxis(&["gh", "--write", "merge o/r#7", "--read-back", "/bin/sh", "-c", "[ \"$(gh pr view 7 --json state --jq .state)\" = MERGED ]", "--", "pr", "merge", "7", "--repo", "o/r", "--squash"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(gh.calls(), vec!["pr merge 7 --repo o/r --squash", "pr view 7 --json state --jq .state"]);
    assert!(o.stderr.contains("praxis: merge o/r#7: done after all: GitHub's state shows it despite the error"), "{}", o.stderr);

    let gh = Gh::new();
    gh.set("fail_write", "");
    let o = gh.praxis(&["gh", "--write", "merge o/r#7", "--read-back", "/bin/sh", "-c", "[ \"$(gh pr view 7 --json state --jq .state)\" = MERGED ]", "--", "pr", "merge", "7"]);
    assert_eq!(o.code, Some(1), "{}", o.stderr);
    assert!(o.stderr.contains("praxis: merge o/r#7: failed: GitHub's state shows it was not done"), "{}", o.stderr);
}

#[test]
fn praxis_gh_with_a_bad_command_line_runs_nothing() {
    let gh = Gh::new();
    let o = gh.praxis(&["gh", "pr", "view", "7"]);
    assert_eq!(o.code, Some(64), "{}", o.stderr);
    assert!(o.stderr.contains("gh's own arguments go after --; nothing was run"), "{}", o.stderr);
    assert!(gh.calls().is_empty());
}

const PRAXIS: &str = env!("CARGO_BIN_EXE_praxis");

/// A merge step that is safe to run again: merge o/r#7 unless it is merged, reading GitHub's state back if the
/// merge answers with an error.
fn merge_once() -> Vec<&'static str> {
    vec!["once", "--what", "merge o/r#7", "--done-if", PRAXIS, "github", "merged", "o/r", "7", "--", PRAXIS, "gh", "--write", "merge o/r#7", "--read-back", PRAXIS, "github", "merged", "o/r", "7", "--", "pr", "merge", "7", "--repo", "o/r", "--squash"]
}

#[test]
fn rerunning_a_merge_job_merges_once() {
    let gh = Gh::new();
    let first = gh.praxis(&merge_once());
    assert_eq!((first.code, first.stdout.as_str()), (Some(0), "merged\n"), "{}", first.stderr);
    assert_eq!(first.stderr, "praxis: merge o/r#7: not done yet; doing it\n");
    let again = gh.praxis(&merge_once());
    assert_eq!((again.code, again.stdout.as_str()), (Some(0), ""), "{}", again.stderr);
    assert_eq!(again.stderr, "praxis: o/r#7 is merged\npraxis: merge o/r#7: already done; skipped\n");
    let view = "pr view 7 --repo o/r --json state --jq .state";
    assert_eq!(gh.calls(), vec![view, "pr merge 7 --repo o/r --squash", view], "one merge in two runs");
}

#[test]
fn rerunning_a_review_job_posts_once() {
    // POST-signed-reviews: a pull request that already has a review by this login is skipped.
    let gh = Gh::new();
    let job = ["once", "--what", "review o/r#7", "--done-if", PRAXIS, "github", "reviewed", "o/r", "7", "BDelanghe", "--", PRAXIS, "gh", "--", "api", "-X", "POST", "repos/o/r/pulls/7/reviews", "-f", "event=COMMENT", "-f", "body=signed"];
    let first = gh.praxis(&job);
    assert_eq!((first.code, first.stdout.as_str()), (Some(0), "{\"id\":1}\n"), "{}", first.stderr);
    let again = gh.praxis(&job);
    assert_eq!((again.code, again.stdout.as_str()), (Some(0), ""), "{}", again.stderr);
    assert_eq!(again.stderr, "praxis: o/r#7 already has a review by BDelanghe: https://github.com/o/r/pull/7#pullrequestreview-1\npraxis: review o/r#7: already done; skipped\n");
    assert_eq!(gh.calls().iter().filter(|c| c.starts_with("api -X POST")).count(), 1);
}

#[test]
fn rerunning_a_pull_request_job_opens_one() {
    // cake: "already has a pull request: skipped".
    let gh = Gh::new();
    let job = ["once", "--what", "open a pull request for wip/x", "--done-if", PRAXIS, "github", "pr-open", "o/r", "wip/x", "--", PRAXIS, "gh", "--", "pr", "create", "--repo", "o/r", "--head", "wip/x", "--draft", "--title", "t", "--body", "b"];
    assert_eq!(gh.praxis(&job).code, Some(0));
    let again = gh.praxis(&job);
    assert_eq!(again.code, Some(0), "{}", again.stderr);
    assert_eq!(again.stderr, "praxis: wip/x already has a pull request: https://github.com/o/r/pull/8\npraxis: open a pull request for wip/x: already done; skipped\n");
    assert_eq!(gh.calls().iter().filter(|c| c.starts_with("pr create")).count(), 1);
}

#[test]
fn when_it_cannot_tell_whether_the_work_is_done_it_does_nothing() {
    let gh = Gh::new();
    gh.set("unreadable", "");
    let o = gh.praxis(&merge_once());
    assert_eq!(o.code, Some(2), "{}", o.stderr);
    assert!(o.stderr.ends_with("praxis: merge o/r#7: could not tell whether it is already done (check exit 2); not done, so a re-run cannot do it twice\n"), "{}", o.stderr);
    assert!(gh.calls().iter().all(|c| !c.starts_with("pr merge")), "no merge was tried");
}

/// A check that says not yet (1) until its third look, then done (0); its looks are counted in the stub state.
const THIRD_LOOK: &str = "n=$(cat \"$STUB_STATE/looks\" 2>/dev/null || echo 0); n=$((n + 1)); echo \"$n\" > \"$STUB_STATE/looks\"; [ \"$n\" -ge 3 ]";

#[test]
fn praxis_wait_logs_every_wait_with_its_reason_and_next_look() {
    let gh = Gh::new();
    let o = gh.praxis(&["wait", "--reason", "checks of abc123 to pass", "--every", "20", "--max", "5", "--", "/bin/sh", "-c", THIRD_LOOK]);
    assert_eq!((o.code, o.stdout.as_str()), (Some(0), ""), "{}", o.stderr);
    let lines: Vec<&str> = o.stderr.lines().collect();
    assert_eq!(lines.len(), 3, "{}", o.stderr);
    assert!(lines[0].starts_with("praxis: waiting: checks of abc123 to pass; look 1 of 5 said not yet; next look in 20 s (at "), "{}", lines[0]);
    assert!(lines[1].starts_with("praxis: waiting: checks of abc123 to pass; look 2 of 5 said not yet; next look in 20 s (at "), "{}", lines[1]);
    assert_eq!(lines[2], "praxis: checks of abc123 to pass: done (look 3 of 5)");
}

#[test]
fn praxis_wait_gives_up_after_its_looks_and_says_so() {
    let gh = Gh::new();
    let o = gh.praxis(&["wait", "--reason", "GitHub to say o/r#7 can merge", "--every", "20", "--max", "2", "--", "/bin/sh", "-c", "exit 1"]);
    assert_eq!(o.code, Some(75), "{}", o.stderr);
    assert!(o.stderr.ends_with("praxis: GitHub to say o/r#7 can merge: gave up waiting: still not done after 2 looks over 20 s\n"), "{}", o.stderr);
}
