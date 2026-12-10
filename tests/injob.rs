//! The in-job verbs run as a job runs them: the praxis binary, a stub `cake` and a stub `gh` on PATH that record
//! every call, and PRAXIS_WAIT_SCALE=0 so a minute's wait takes no time (the log still says 60 s). Nothing here
//! uses the network. Praxis reads GitHub only through the stub cake; the stub gh stands for a job's own act.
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

/// A stub cake (bdelanghe/cake#276), the door every GitHub call of a job goes through; every call is appended to
/// `cake_calls`.
/// - `cake gh read --github-repo o/r [--pr N]... [--head B]... --json` answers cake's JSON from the stub's state
///   (`state`, `unreadable`, `reviews` as BDelanghe's, `pr` as the head's open pull request) and is one line in
///   `calls`, as GitHub would see one GraphQL query; `limited` refuses that many reads for GitHub's rate limit.
/// - `budget_spent`: a read is refused with 75 as `cake budget` refuses a background read inside the reserve.
/// - any other `cake gh` verb is cake's usage error (there is no `cake gh call`); any other verb is a verb this
///   cake does not have.
const CAKE: &str = r#"#!/bin/sh
s="$STUB_STATE"
echo "$*" >> "$s/cake_calls"
case "$1 $2" in
  "gh read")
    if [ -f "$s/budget_spent" ]; then
      echo "cake gh read: the shared GitHub budget is spent: wait: graphql 1500 of 5000 left; the last 1500 are kept for runs under the owner's key; resets 19:00 UTC (in 42 min); nothing was sent" >&2
      exit 75
    fi
    echo "cake $*" >> "$s/calls"
    n=$(cat "$s/count" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$s/count"
    if [ "$n" -le "$(cat "$s/limited" 2>/dev/null || echo 0)" ]; then
      echo "Error: gh api graphql: GraphQL: API rate limit already exceeded for user ID 1. (RATE_LIMITED)" >&2
      exit 1
    fi
    [ -f "$s/unreadable" ] && { echo "POST /graphql -> 500" >&2; exit 1; }
    st=$(cat "$s/state" 2>/dev/null || echo OPEN)
    merged=false; [ "$st" = MERGED ] && merged=true
    revs=""
    if [ -f "$s/reviews" ]; then
      while read -r u; do revs="$revs${revs:+,}{\"login\":\"BDelanghe\",\"url\":\"$u\"}"; done < "$s/reviews"
    fi
    open=""; [ -s "$s/pr" ] && open="{\"number\":8,\"url\":\"$(cat "$s/pr")\"}"
    prs=""; heads=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --pr) prs="$prs${prs:+,}{\"number\":$2,\"state\":\"$st\",\"merged\":$merged,\"reviews\":[$revs]}"; shift 2 ;;
        --head) heads="$heads${heads:+,}{\"head\":\"$2\",\"open\":[$open]}"; shift 2 ;;
        *) shift ;;
      esac
    done
    echo "{\"repo\":\"o/r\",\"prs\":[$prs],\"heads\":[$heads]}"; exit 0 ;;
  "gh "*)
    echo "Error: usage: cake gh read --github-repo o/r [--pr N]... [--head BRANCH]... [--for background|key-run] [--github gh] [--json] (there is no \`cake gh $2\`: a job writes through cake's own verbs)" >&2
    exit 1 ;;
esac
echo "Error: usage: cake <verb> [--repo R] [--base B]" >&2
exit 1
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
        for (name, script) in [("gh", GH), ("cake", CAKE)] {
            let p = dir.path().join("bin").join(name);
            fs::write(&p, script).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Gh { dir }
    }
    fn cake_calls(&self) -> Vec<String> {
        fs::read_to_string(self.state().join("cake_calls")).unwrap_or_default().lines().map(String::from).collect()
    }
    /// The environment a job gets: the stubs first on PATH, the stub state, waits that take no time, and its own
    /// Praxis state dir (where the loop guard counts).
    fn env(&self, c: &mut Command) {
        let path = format!("{}:{}", self.dir.path().join("bin").display(), std::env::var("PATH").unwrap_or_default());
        c.env("PATH", path).env("STUB_STATE", self.state()).env("PRAXIS_WAIT_SCALE", "0").env("PRAXIS_STATE", self.dir.path().join("praxis-state")).env_remove("PRAXIS_CAKE").env_remove("PRAXIS_GH_PER_MINUTE");
    }
    /// A job script run by /bin/sh, with PRAXIS_BIN as `praxis run` gives it.
    fn job(&self, script: &str) -> Out {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]).env("PRAXIS_BIN", env!("CARGO_BIN_EXE_praxis"));
        self.env(&mut c);
        let o = c.output().expect("the job runs");
        Out { code: o.status.code(), stdout: String::from_utf8_lossy(&o.stdout).into(), stderr: String::from_utf8_lossy(&o.stderr).into() }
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
        let mut c = Command::new(env!("CARGO_BIN_EXE_praxis"));
        c.args(args);
        self.env(&mut c);
        let o = c.output().expect("praxis runs");
        Out { code: o.status.code(), stdout: String::from_utf8_lossy(&o.stdout).into(), stderr: String::from_utf8_lossy(&o.stderr).into() }
    }
}

#[test]
fn praxis_github_waits_out_the_rate_limit_and_passes_the_answer_through() {
    let gh = Gh::new();
    gh.set("limited", "2");
    let o = gh.praxis(&["github", "prs", "o/r", "7"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    let answer: serde_json::Value = serde_json::from_str(o.stdout.trim_end()).expect("only GitHub's answer is on stdout");
    assert_eq!(answer["number"], 7);
    assert_eq!(gh.calls(), vec!["cake gh read --github-repo o/r --pr 7 --json"; 3]);
    let waits: Vec<&str> = o.stderr.lines().collect();
    assert_eq!(waits.len(), 2, "{}", o.stderr);
    assert!(waits[0].starts_with("praxis: waiting: GitHub's rate limit refused cake gh read (Error: gh api graphql: GraphQL: API rate limit already exceeded"), "{}", waits[0]);
    assert!(waits[0].contains("; retry 1 of 30; next look in 60 s (at ") && waits[1].contains("; retry 2 of 30; "), "{}", o.stderr);
}

#[test]
fn praxis_github_gives_up_with_75_and_says_nothing_changed() {
    let gh = Gh::new();
    gh.set("limited", "1000");
    let o = gh.praxis(&["github", "prs", "o/r", "7"]);
    assert_eq!((o.code, o.stdout.as_str()), (Some(75), ""), "{}", o.stderr);
    assert_eq!(gh.calls().len(), 31);
    assert!(o.stderr.ends_with("praxis: gave up on cake gh read: GitHub's rate limit refused it 31 times over 30 minutes; this call changed nothing\n"), "{}", o.stderr);
}

#[test]
fn praxis_gh_and_its_writes_are_refused_because_cake_has_no_write_verb_for_them() {
    // there is no `cake gh call`; a merge, a review post or a pull request goes through cake's own verbs
    let gh = Gh::new();
    for args in [
        vec!["gh", "--", "api", "user"],
        vec!["gh", "--write", "merge o/r#7", "--read-back", PRAXIS, "github", "merged", "o/r", "7", "--", "pr", "merge", "7", "--repo", "o/r", "--squash"],
        vec!["gh", "--", "api", "-X", "POST", "repos/o/r/pulls/7/reviews", "-f", "event=COMMENT"],
        vec!["gh", "--", "pr", "create", "--repo", "o/r", "--head", "wip/x"],
    ] {
        let o = gh.praxis(&args);
        assert_eq!((o.code, o.stdout.as_str()), (Some(69), ""), "{args:?}: {}", o.stderr);
        assert!(o.stderr.contains("no narrow cake write verb does this yet (there is no `cake gh call`") && o.stderr.ends_with("Praxis does not fall back to raw gh, so nothing was sent to GitHub\n"), "{}", o.stderr);
    }
    assert!(gh.calls().is_empty() && gh.cake_calls().is_empty(), "nothing ran: {:?} {:?}", gh.calls(), gh.cake_calls());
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

/// A merge step that is safe to run again: merge o/r#7 unless it is merged. The act is the job's own command
/// (here the stub gh); `praxis once` only decides whether it runs.
fn merge_once() -> Vec<&'static str> {
    vec!["once", "--what", "merge o/r#7", "--done-if", PRAXIS, "github", "merged", "o/r", "7", "--", "gh", "pr", "merge", "7", "--repo", "o/r", "--squash"]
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
    let read = "cake gh read --github-repo o/r --pr 7 --json";
    assert_eq!(gh.calls(), vec![read, "pr merge 7 --repo o/r --squash", read], "one merge in two runs");
}

#[test]
fn rerunning_a_review_job_posts_once() {
    // POST-signed-reviews: a pull request that already has a review by this login is skipped.
    let gh = Gh::new();
    let job = ["once", "--what", "review o/r#7", "--done-if", PRAXIS, "github", "reviewed", "o/r", "7", "BDelanghe", "--", "gh", "api", "-X", "POST", "repos/o/r/pulls/7/reviews", "-f", "event=COMMENT", "-f", "body=signed"];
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
    let job = ["once", "--what", "open a pull request for wip/x", "--done-if", PRAXIS, "github", "pr-open", "o/r", "wip/x", "--", "gh", "pr", "create", "--repo", "o/r", "--head", "wip/x", "--draft", "--title", "t", "--body", "b"];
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

#[test]
fn praxis_github_calls_go_through_cake_and_never_raw_gh() {
    let gh = Gh::new();
    assert_eq!(gh.praxis(&["github", "merged", "o/r", "7"]).code, Some(1));
    assert_eq!(gh.praxis(&["github", "pr-open", "o/r", "wip/x"]).code, Some(1));
    assert_eq!(gh.cake_calls(), vec!["gh read --github-repo o/r --pr 7 --json", "gh read --github-repo o/r --head wip/x --json"]);
    // with no cake there is no fallback: gh is never called, and the verb needed is named
    let gh = Gh::new();
    let mut c = Command::new(PRAXIS);
    c.args(["github", "merged", "o/r", "7"]);
    gh.env(&mut c);
    let o = c.env("PRAXIS_CAKE", gh.dir.path().join("no-cake")).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(75), "{err}");
    assert!(err.contains("cake gh read needs `cake gh read` (bdelanghe/cake)") && err.contains("is not installed; Praxis does not fall back to raw gh, so nothing was sent to GitHub"), "{err}");
    assert!(gh.calls().is_empty(), "gh was not run: {:?}", gh.calls());
}

#[test]
fn praxis_github_prs_reads_many_pull_requests_in_one_query() {
    let gh = Gh::new();
    gh.set("state", "MERGED");
    let o = gh.praxis(&["github", "prs", "o/r", "7", "8", "9"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(gh.calls(), vec!["cake gh read --github-repo o/r --pr 7 --pr 8 --pr 9 --json"], "one query for three");
    let numbers: Vec<u64> = o.stdout.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["number"].as_u64().unwrap()).collect();
    assert_eq!(numbers, [7, 8, 9]);
}

#[test]
fn a_job_polling_github_in_a_tight_loop_is_refused_and_pointed_to_wait_and_once() {
    let gh = Gh::new();
    let o = gh.job("i=0; while [ $i -lt 30 ]; do \"$PRAXIS_BIN\" github prs o/r 7 > /dev/null || exit $?; i=$((i + 1)); done");
    assert_eq!(o.code, Some(75), "{}", o.stderr);
    assert_eq!(gh.calls().len(), 10, "ten calls in a minute, then the loop is stopped before it spends more");
    assert!(o.stderr.contains("praxis: cake gh read refused: this job made 10 GitHub calls in the last minute, which is a loop"), "{}", o.stderr);
    assert!(o.stderr.contains("praxis wait --every 60") && o.stderr.contains("praxis once") && o.stderr.ends_with("nothing was sent to GitHub\n"), "{}", o.stderr);
}

#[test]
fn a_call_past_the_shared_budget_is_refused_by_cake_and_says_when_it_resets() {
    let gh = Gh::new();
    gh.set("budget_spent", "");
    let o = gh.praxis(&merge_once());
    assert_eq!(o.code, Some(2), "{}", o.stderr);
    assert!(o.stderr.contains("cake gh read: the shared GitHub budget is spent: wait: graphql 1500 of 5000 left") && o.stderr.contains("resets 19:00 UTC (in 42 min)"), "{}", o.stderr);
    assert!(o.stderr.contains("praxis: cake gh read refused by cake for the shared hourly GitHub budget; nothing was sent to GitHub"), "{}", o.stderr);
    assert!(o.stderr.contains("could not tell whether it is already done (check exit 75)"), "the 75 is passed on: {}", o.stderr);
    assert_eq!(gh.cake_calls().len(), 1, "no retry was waited out");
    assert!(gh.calls().is_empty(), "nothing reached GitHub, and the merge was not tried");
}
