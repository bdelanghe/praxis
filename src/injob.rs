//! What Praxis gives a job to call (requirements/must-do.json, area in-job). A job is a bash script `praxis run`
//! starts; its glue stays thin and calls these praxis subcommands (a local job finds praxis in `PRAXIS_BIN`):
//! - `praxis gh [--write <what> --read-back <check...>] -- <gh args>`: refused with 69, sending nothing: cake has
//!   no narrow verb for a raw gh call (see below). [`gh_write`] keeps the rule for a write through a cake write
//!   verb: an error answer is checked against GitHub's real state (the read-back) before it is called a failure.
//! - Every GitHub read is waited out on GitHub's rate limit: a refused call is logged, waited for a minute and
//!   tried again, up to 30 times; then it stops with 75 and says the call changed nothing. A write is sent once:
//!   its rate-limit refusal is read back like any error, because a verb that makes several calls may have made some.
//! - `praxis once --what <what> --done-if <check...> -- <command...>`: runs the command only when the check says
//!   the work is not done yet, so re-running a job that posts or merges is safe.
//! - `praxis github merged|reviewed|pr-open ...`: the checks for that, read from GitHub through cake.
//! - `praxis wait --reason <why> --every <s> --max <looks> -- <check...>`: looks until the check says done, and
//!   logs every wait with its reason and its next look, so a run never waits silently. `praxis run` flags in its
//!   summary any silence over a minute that no "next look in N s" line announced (run.rs).
//! - `praxis github prs OWNER/REPO PR...`: many pull requests' state in one read (one GraphQL query in cake).
//!
//! Every GitHub call these verbs make leaves Praxis at one point, [`through_cake`]: cake, the fleet's GitHub door
//! (`PRAXIS_CAKE`, default `cake` on PATH). Reads are one batched `cake gh read` (one GraphQL query). Cake spends
//! only under its `cake budget` rule (the account's hourly limits are shared by every session and Bobby's
//! terminal; the last part of each pool is kept for runs under his key) and refuses a read that would cut into
//! that with 75 and when it resets; Praxis passes that on without waiting it out. Praxis keeps no budget, knows
//! no address, and never falls back to raw gh: no cake, or a cake without the verb, sends nothing and says which
//! verb is needed. Writes have no door yet: cake has no narrow write verb that does exactly what a `gh` write
//! does (there is no `cake gh call`), so `praxis gh` refuses every call and names that; a job writes through
//! cake's own verbs. Before each call Praxis counts the job's GitHub calls
//! in the last minute (`gh-calls` in its state dir, under a flock; the job is the calling process's parent) and
//! refuses past `PRAXIS_GH_PER_MINUTE` (default 10), pointing to `praxis wait` and `praxis once`, so a polling
//! loop in a job script fails fast instead of spending the budget.
//!
//! A check is any command: exit 0 yes, 1 no, anything else cannot tell. Everything logged goes to stderr with the
//! prefix `praxis: `, so `$(praxis github prs ...)` captures only GitHub's answer. `PRAXIS_WAIT_SCALE` (for tests)
//! multiplies every sleep; the log still says the real interval.
use crate::chitin::Shown;
use crate::clock;
use crate::out::{self, Stream};
use serde_json::Value;
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Retries after a rate-limit refusal, one a minute: half an hour in all.
pub const GH_RETRIES: u32 = 30;
pub const GH_EVERY_S: u64 = 60;
/// The status of a call GitHub refused every time for its rate limit (EX_TEMPFAIL): it changed nothing.
pub const GAVE_UP: i32 = 75;
/// The status of a command line that cannot be read (EX_USAGE): nothing was run.
pub const BAD_USAGE: i32 = 64;
/// GitHub calls one job may make in a minute before Praxis calls it a loop (`PRAXIS_GH_PER_MINUTE` overrides).
pub const GH_PER_MINUTE: usize = 10;
/// The status of `praxis gh`, which has no cake verb to go through (EX_UNAVAILABLE): nothing was sent.
pub const NO_DOOR: i32 = 69;
/// What cake says when it refuses a read for the shared budget (cake gh_read.rs, budget.rs); it sent nothing.
const CAKE_BUDGET_SPENT: &str = "the shared GitHub budget is spent";
/// What cake says when it could not read GitHub's rate limit first; it sent nothing, and this is not a refusal
/// for the rate limit to wait out.
const CAKE_NO_RATE: &str = "could not read GitHub's rate limit";
/// What cake says to a verb it does not have.
const CAKE_NO_VERB: &str = "usage: cake <verb>";
/// What `System::run` says of a program it could not start.
const NOT_STARTED: &str = "praxis: could not start ";

pub const USAGE: &str = "in a job (logs go to stderr, answers to stdout):
  praxis gh [--write WHAT --read-back <check...>] -- <gh args>
        refused with 69, nothing sent: cake has no narrow verb for a raw gh call; write with cake's own verbs
  praxis once --what WHAT --done-if <check...> -- <command...>
        0 skipped (already done), the command's own status when it ran, 2 when it could not tell (nothing done)
  praxis github merged OWNER/REPO PR           the pull request is merged
  praxis github reviewed OWNER/REPO PR LOGIN   it has a review by LOGIN (any case)
  praxis github pr-open OWNER/REPO BRANCH      an open pull request has that head branch
  praxis github prs OWNER/REPO PR...           many pull requests' state in one read, one JSON line each
  every GitHub call goes through cake (PRAXIS_CAKE, default cake), whose budget rule may refuse it with 75;
  GitHub's rate limit is waited out (each wait logged); more than PRAXIS_GH_PER_MINUTE (default 10) calls a
  minute from one job is a loop and is refused
  praxis wait --reason WHY --every SECONDS --max LOOKS -- <check...>
        looks until <check> says 0; each wait logged with WHY and the next look; 75 after LOOKS looks,
        the check's own status when it says neither 0 nor 1
  a check exits 0 yes, 1 no, anything else cannot tell; 75 means GitHub's rate limit refused every try";

/// What a command answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// A check's verdict from its exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Yes,
    No,
    Unknown(i32),
}

impl Verdict {
    pub fn of(code: i32) -> Verdict {
        match code {
            0 => Verdict::Yes,
            1 => Verdict::No,
            c => Verdict::Unknown(c),
        }
    }

    /// The exit status that says this verdict: 0 yes, 1 no, else the check's own status.
    pub fn code(self) -> i32 {
        match self {
            Verdict::Yes => 0,
            Verdict::No => 1,
            Verdict::Unknown(c) => c,
        }
    }
}

/// Everything a step touches, so its logic is tested without processes or time. `System` is the real one.
pub trait World {
    /// Runs argv to its end with its output captured.
    fn run(&mut self, argv: &[String]) -> Answer;
    fn sleep(&mut self, secs: u64);
    fn now_secs(&self) -> u64;
    /// Bytes for the job's stdout (the real one writes them as data: each JSON line re-escaped losslessly, any
    /// other line a `Shown`).
    fn out(&mut self, bytes: &[u8]);
    /// Bytes for the job's stderr (its log; the real one writes each line as a `Shown`).
    fn err(&mut self, bytes: &[u8]);
    /// Runs argv to its end, its stdout and stderr passed on line by line as `out` and `err` would; its status.
    fn exec(&mut self, argv: &[String]) -> i32;
    /// The cake program GitHub calls go through.
    fn cake(&self) -> String;
    /// Counts one GitHub call of this job, or says why it is refused as a loop (then it is not counted).
    fn count_call(&mut self) -> Result<(), String>;
}

/// One log line: `line` through `Shown`, so a newline or a bidi control in a reason, a work description or an
/// option cannot add a line or reorder it.
pub fn say(w: &mut dyn World, line: &str) {
    w.err(format!("praxis: {}\n", Shown::new(line)).as_bytes());
}

/// What a child wrote (a check's output, cake's or GitHub's error text), copied to the log line by line, each a
/// `Shown`. Not through `say`: these are the child's words, not praxis's, so they do not get the `praxis: ` prefix.
fn relay(w: &mut dyn World, bytes: &[u8]) {
    let mut t = String::new();
    for l in String::from_utf8_lossy(bytes).lines() {
        t.push_str(Shown::new(l).as_str());
        t.push('\n');
    }
    if !t.is_empty() {
        w.err(t.as_bytes());
    }
}

/// True when gh's error text says GitHub refused the call for a rate limit: primary, secondary, GraphQL's
/// RATE_LIMITED or HTTP 429. GitHub does not carry out a call it refuses for its rate limit.
pub fn rate_limited(stderr: &[u8]) -> bool {
    let s = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    s.contains("rate limit") || s.contains("rate_limit") || s.contains("http 429")
}

/// Logs why it waits and when it looks again (in seconds and as a UTC clock time), then sleeps.
pub fn wait(w: &mut dyn World, secs: u64, reason: &str) {
    let at = clock::iso(w.now_secs() + secs);
    say(w, &format!("waiting: {reason}; next look in {secs} s (at {})", &at[11..]));
    w.sleep(secs);
}

/// The verb of a cake command line: its words before the first option (`gh read`, `land`).
fn cake_verb(cake_args: &[String]) -> String {
    cake_args.iter().take_while(|a| !a.starts_with('-')).cloned().collect::<Vec<_>>().join(" ")
}

fn first_line(b: &[u8]) -> String {
    Shown::line(String::from_utf8_lossy(b).lines().next().unwrap_or(""), 160).into_string()
}

/// The one point every GitHub call of a job leaves Praxis: `<cake> <cake_args>` (`call` names it in the log),
/// with GitHub's rate limit waited out. Some(the answer) once GitHub answers anything but a rate-limit refusal.
/// None when nothing reached GitHub, with the reason logged: the job is looping (more calls a minute than
/// allowed), cake is missing or lacks the verb (`cake gh <verb>` is named; there is no fallback to raw gh), cake
/// refused it for the shared budget (its 75 is passed on, never waited out), or the rate limit refused the first
/// try and 30 retries a minute apart. Cake failing to read the rate limit is its own answer, not a refusal to wait.
pub fn through_cake(w: &mut dyn World, cake_args: &[String], call: &str) -> Option<Answer> {
    send(w, cake_args, call, true)
}

/// `through_cake`, where `retry_limited` says whether a rate-limit refusal is waited out and sent again. A write is not:
/// one write verb can make several GitHub calls (create, then labels; merge, then delete the branch), and the limit
/// may refuse a later one after earlier ones took effect, so sending it again could act twice. A write's rate-limit
/// refusal is returned as its answer, and `gh_write` reads GitHub's state back instead.
fn send(w: &mut dyn World, cake_args: &[String], call: &str, retry_limited: bool) -> Option<Answer> {
    if let Err(why) = w.count_call() {
        say(w, &format!("{call} refused: {why}; nothing was sent to GitHub"));
        return None;
    }
    let cake = w.cake();
    let argv: Vec<String> = std::iter::once(cake.clone()).chain(cake_args.iter().cloned()).collect();
    let verb = cake_verb(cake_args);
    let mut retry = 0;
    loop {
        let a = w.run(&argv);
        let (missing, spent, unread) = {
            let err = String::from_utf8_lossy(&a.stderr);
            let missing = if a.code == 127 && err.starts_with(NOT_STARTED) {
                Some("is not installed")
            } else if a.code != 0 && err.contains(CAKE_NO_VERB) {
                Some("has no such verb")
            } else {
                None
            };
            (missing, a.code != 0 && err.contains(CAKE_BUDGET_SPENT), err.contains(CAKE_NO_RATE))
        };
        if let Some(why) = missing {
            say(w, &format!("{call} needs `cake {verb}` (bdelanghe/cake), the fleet's door to GitHub, and {cake} {why}; Praxis does not fall back to raw gh, so nothing was sent to GitHub"));
            return None;
        }
        if spent {
            relay(w, &a.stderr);
            say(w, &format!("{call} refused by cake for the shared hourly GitHub budget; nothing was sent to GitHub"));
            return None;
        }
        if a.code == 0 || unread || !rate_limited(&a.stderr) || !retry_limited {
            return Some(a);
        }
        if retry >= GH_RETRIES {
            say(w, &format!("gave up on {call}: GitHub's rate limit refused it {} times over {} minutes; this call changed nothing", retry + 1, retry as u64 * GH_EVERY_S / 60));
            return None;
        }
        retry += 1;
        wait(w, GH_EVERY_S, &format!("GitHub's rate limit refused {call} ({}); retry {retry} of {GH_RETRIES}", first_line(&a.stderr)));
    }
}

/// Why `praxis gh -- <gh args>` sends nothing: cake, the only door, has no verb that does exactly what a raw gh
/// call does (there is no `cake gh call`; `cake gh read` is reads only, `cake land` and `cake serve` carry their
/// own signing and order), and Praxis never falls back to raw gh.
pub fn no_door(gh_args: &[String]) -> String {
    let call = std::iter::once("gh").chain(gh_args.iter().take(2).map(String::as_str)).collect::<Vec<_>>().join(" ");
    format!("`{call}` refused: Praxis sends GitHub calls only through cake, and no narrow cake write verb does this yet (there is no `cake gh call`; `cake gh read` only reads); read with `praxis github`, write with cake's own verbs; Praxis does not fall back to raw gh, so nothing was sent to GitHub")
}

/// Pull requests by number and branches by name, read in ONE call (`cake gh read`: one GraphQL query): cake's
/// JSON, `{"prs": [{number, url, state, merged, draft, review_decision, reviews: [{login, url}], checks, ..}],
/// "heads": [{head, open: [{number, url}]}]}`. Err(the verdict) when it could not be read (the reason logged).
pub fn read(w: &mut dyn World, repo: &str, prs: &[&str], heads: &[&str]) -> Result<Value, Verdict> {
    let mut args = strings(&["gh", "read", "--github-repo", repo]);
    for &p in prs {
        args.extend(strings(&["--pr", p]));
    }
    for &h in heads {
        args.extend(strings(&["--head", h]));
    }
    args.push("--json".into());
    let a = through_cake(w, &args, "cake gh read").ok_or(Verdict::Unknown(GAVE_UP))?;
    if a.code != 0 {
        relay(w, &a.stderr);
        return Err(Verdict::Unknown(2));
    }
    serde_json::from_slice(&a.stdout).map_err(|e| {
        say(w, &format!("cake gh read answered with something that is not JSON ({e})"));
        Verdict::Unknown(2)
    })
}

/// The loop guard's rule over the ledger `text` (lines `<job> <unix seconds>`): Ok(the ledger to write, with
/// this call added and calls older than a minute dropped) or Err(why it is a loop; then nothing is added).
pub fn admit_call(text: &str, job: &str, now: u64, per_minute: usize) -> Result<String, String> {
    let recent: Vec<(&str, u64)> = text
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter_map(|(j, t)| Some((j, t.trim().parse::<u64>().ok()?)))
        .filter(|(_, t)| *t + 60 > now)
        .collect();
    let mine = recent.iter().filter(|(j, _)| *j == job).count();
    if mine >= per_minute {
        return Err(format!("this job made {mine} GitHub calls in the last minute, which is a loop (at most {per_minute} a minute, PRAXIS_GH_PER_MINUTE); poll with `praxis wait --every 60 -- <check>` or guard work with `praxis once`, and read many pull requests at once with `praxis github prs`"));
    }
    let mut out: String = recent.iter().map(|(j, t)| format!("{j} {t}\n")).collect();
    out.push_str(&format!("{job} {now}\n"));
    Ok(out)
}

/// Runs a check with everything it prints sent to the log, and reads its verdict.
pub fn check(w: &mut dyn World, argv: &[String]) -> Verdict {
    let a = w.run(argv);
    relay(w, &a.stdout);
    relay(w, &a.stderr);
    Verdict::of(a.code)
}

/// A write through a cake write verb (`cake_args`, e.g. `land ...`). A write GitHub answered with an error may
/// still have happened (cake 10e: 243 merged despite an error), so before it is called failed, `read_back` reads
/// GitHub's real state. A write is sent once: a rate-limit refusal is such an error too (the verb may have made
/// some of its calls before the limit refused one), so it is read back, never sent again. Status: 0 done (at once,
/// or after all), 1 failed (the state shows it not done), 2 unknown (the state could not be read), 75 when nothing
/// reached GitHub (cake or the loop guard refused it: nothing changed, so nothing is read back).
pub fn gh_write(w: &mut dyn World, what: &str, read_back: &[String], cake_args: &[String]) -> i32 {
    let call = format!("cake {}", cake_verb(cake_args));
    let Some(a) = send(w, cake_args, &call, false) else {
        say(w, &format!("{what}: not written; nothing reached GitHub, so nothing was changed"));
        return GAVE_UP;
    };
    w.out(&a.stdout);
    relay(w, &a.stderr);
    if a.code == 0 {
        return 0;
    }
    say(w, &format!("{what}: GitHub answered with an error (cake exit {}); reading GitHub's state before calling it failed", a.code));
    match check(w, read_back) {
        Verdict::Yes => {
            say(w, &format!("{what}: done after all: GitHub's state shows it despite the error"));
            0
        }
        Verdict::No => {
            say(w, &format!("{what}: failed: GitHub's state shows it was not done"));
            1
        }
        Verdict::Unknown(c) => {
            say(w, &format!("{what}: unknown: GitHub answered with an error and its state could not be read (check exit {c}); it may or may not have happened"));
            2
        }
    }
}

/// Runs `act` only when `done` says the work is not done yet, so a job that posts or merges is safe to run again.
/// Status: 0 when it was already done (skipped), `act`'s own status when it ran, 2 when `done` could not tell
/// (then nothing was done, so a re-run cannot do it twice).
pub fn once(w: &mut dyn World, what: &str, done: &[String], act: &[String]) -> i32 {
    match check(w, done) {
        Verdict::Yes => {
            say(w, &format!("{what}: already done; skipped"));
            0
        }
        Verdict::No => {
            say(w, &format!("{what}: not done yet; doing it"));
            w.exec(act)
        }
        Verdict::Unknown(c) => {
            say(w, &format!("{what}: could not tell whether it is already done (check exit {c}); not done, so a re-run cannot do it twice"));
            2
        }
    }
}

fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// The pull request is merged.
pub fn merged(w: &mut dyn World, repo: &str, pr: &str) -> Verdict {
    let v = match read(w, repo, &[pr], &[]) {
        Ok(v) => v,
        Err(v) => return v,
    };
    match v["prs"][0]["state"].as_str() {
        Some("MERGED") => {
            say(w, &format!("{repo}#{pr} is merged"));
            Verdict::Yes
        }
        Some("OPEN" | "CLOSED") => Verdict::No,
        _ => Verdict::Unknown(2),
    }
}

/// The pull request has a review by `login`, compared in any case (POST-signed-reviews: one review per login).
pub fn reviewed(w: &mut dyn World, repo: &str, pr: &str, login: &str) -> Verdict {
    if login.is_empty() || !login.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        say(w, &format!("{login:?} is not a GitHub login"));
        return Verdict::Unknown(2);
    }
    let v = match read(w, repo, &[pr], &[]) {
        Ok(v) => v,
        Err(v) => return v,
    };
    let Some(reviews) = v["prs"][0]["reviews"].as_array() else {
        return Verdict::Unknown(2);
    };
    match reviews.iter().find(|r| r["login"].as_str().is_some_and(|l| l.eq_ignore_ascii_case(login))) {
        Some(r) => {
            say(w, &format!("{repo}#{pr} already has a review by {login}: {}", r["url"].as_str().unwrap_or("")));
            Verdict::Yes
        }
        None => Verdict::No,
    }
}

/// An open pull request has `head` as its head branch (cake: "already has a pull request: skipped").
pub fn pr_open(w: &mut dyn World, repo: &str, head: &str) -> Verdict {
    let v = match read(w, repo, &[], &[head]) {
        Ok(v) => v,
        Err(v) => return v,
    };
    let Some(open) = v["heads"][0]["open"].as_array() else {
        return Verdict::Unknown(2);
    };
    match open.first() {
        Some(p) => {
            say(w, &format!("{head} already has a pull request: {}", p["url"].as_str().unwrap_or("")));
            Verdict::Yes
        }
        None => Verdict::No,
    }
}

/// Many pull requests' state in one read: one JSON line per pull request on stdout (cake's fields). Status 0, or
/// the read's verdict code when it could not be read.
pub fn prs(w: &mut dyn World, repo: &str, numbers: &[&str]) -> i32 {
    let v = match read(w, repo, numbers, &[]) {
        Ok(v) => v,
        Err(v) => return v.code(),
    };
    let Some(prs) = v["prs"].as_array().filter(|p| p.len() == numbers.len()) else {
        say(w, &format!("cake gh read did not answer for each of the {} pull requests", numbers.len()));
        return 2;
    };
    for p in prs {
        // Through the one JSON writer: a hidden character in a title or a login is a \uXXXX escape, read back the same.
        let mut l = out::json_bytes(p).expect("a JSON value serializes");
        l.push(b'\n');
        w.out(&l);
    }
    0
}

/// `praxis once --what WHAT --done-if <check...> -- <command...>`: the check ends at the first `--`, so the
/// command may hold its own (`sh -c '...' -- ...`).
fn cmd_once(args: &[String], w: &mut dyn World) -> Result<i32, String> {
    let (mut what, mut done, mut i) = (None::<String>, vec![], 0);
    let act = loop {
        match args.get(i).map(String::as_str) {
            Some("--") => break &args[i + 1..],
            Some("--what") => {
                what = Some(args.get(i + 1).ok_or("--what needs what the work is")?.clone());
                i += 2;
            }
            Some("--done-if") => {
                i += 1;
                while let Some(a) = args.get(i).filter(|a| *a != "--") {
                    done.push(a.clone());
                    i += 1;
                }
            }
            Some(other) => return Err(format!("praxis once: unknown option {other}; the command goes after --")),
            None => return Err("praxis once needs -- before the command".into()),
        }
    };
    let what = what.ok_or("praxis once needs --what")?;
    if done.is_empty() || act.is_empty() {
        return Err("praxis once needs a check after --done-if and a command after --".into());
    }
    Ok(once(w, &what, &done, act))
}

/// `praxis github merged|reviewed|pr-open ...`: a check's status.
fn cmd_github(args: &[String], w: &mut dyn World) -> Result<i32, String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    fn repo_ok(r: &str) -> bool {
        r.split('/').count() == 2 && r.split('/').all(|p| !p.is_empty())
    }
    fn pr_ok(p: &str) -> bool {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
    }
    let v = match *a.as_slice() {
        ["merged", repo, pr] if repo_ok(repo) && pr_ok(pr) => merged(w, repo, pr),
        ["reviewed", repo, pr, login] if repo_ok(repo) && pr_ok(pr) => reviewed(w, repo, pr, login),
        ["pr-open", repo, head] if repo_ok(repo) && !head.is_empty() => pr_open(w, repo, head),
        ["prs", repo, ref numbers @ ..] if repo_ok(repo) && !numbers.is_empty() && numbers.iter().all(|p| pr_ok(p)) => return Ok(prs(w, repo, numbers)),
        _ => return Err("praxis github: merged OWNER/REPO PR | reviewed OWNER/REPO PR LOGIN | pr-open OWNER/REPO BRANCH | prs OWNER/REPO PR...".into()),
    };
    Ok(v.code())
}

/// Looks with `check` until it says done, at most `max` times, `every` seconds apart; each wait between looks is
/// logged with `reason` and the next look. Status: 0 done; 75 when it still said not yet at the last look; the
/// check's own status when it said neither (a failed check is not waited out).
pub fn wait_until(w: &mut dyn World, reason: &str, every: u64, max: u32, argv: &[String]) -> i32 {
    for look in 1..=max {
        match check(w, argv) {
            Verdict::Yes => {
                say(w, &format!("{reason}: done (look {look} of {max})"));
                return 0;
            }
            Verdict::No if look < max => wait(w, every, &format!("{reason}; look {look} of {max} said not yet")),
            Verdict::No => {}
            Verdict::Unknown(c) => {
                say(w, &format!("{reason}: stopped waiting: the check exited {c}, neither done (0) nor not yet (1)"));
                return c;
            }
        }
    }
    say(w, &format!("{reason}: gave up waiting: still not done after {max} looks over {} s", u64::from(max.saturating_sub(1)) * every));
    GAVE_UP
}

/// `praxis wait --reason WHY --every SECONDS --max LOOKS -- <check...>`.
fn cmd_wait(args: &[String], w: &mut dyn World) -> Result<i32, String> {
    let (mut reason, mut every, mut max, mut i) = (None::<String>, None::<u64>, None::<u32>, 0);
    let argv = loop {
        let value = || args.get(i + 1).cloned().ok_or_else(|| format!("{} needs a value", args[i]));
        match args.get(i).map(String::as_str) {
            Some("--") => break &args[i + 1..],
            Some("--reason") => reason = Some(value()?),
            Some("--every") => every = Some(value()?.parse().map_err(|_| "--every needs whole seconds")?),
            Some("--max") => max = Some(value()?.parse().map_err(|_| "--max needs a whole number of looks")?),
            Some(other) => return Err(format!("praxis wait: unknown option {other}; the check goes after --")),
            None => return Err("praxis wait needs -- before the check".into()),
        }
        i += 2;
    };
    match (reason.filter(|r| !r.trim().is_empty()), every.filter(|e| *e > 0), max.filter(|m| *m > 0)) {
        (Some(reason), Some(every), Some(max)) if !argv.is_empty() => Ok(wait_until(w, &reason, every, max, argv)),
        _ => Err("praxis wait needs --reason, --every (at least 1 s), --max (at least 1 look) and a check after --".into()),
    }
}

/// `praxis gh [--write WHAT --read-back <check...>] -- <gh args>`.
fn cmd_gh(args: &[String], w: &mut dyn World) -> Result<i32, String> {
    let (mut what, mut read_back, mut i) = (None::<String>, vec![], 0);
    let gh_args = loop {
        match args.get(i).map(String::as_str) {
            Some("--") => break &args[i + 1..],
            Some("--write") => {
                what = Some(args.get(i + 1).ok_or("--write needs what the write does")?.clone());
                i += 2;
            }
            Some("--read-back") => {
                i += 1;
                while let Some(a) = args.get(i).filter(|a| *a != "--") {
                    read_back.push(a.clone());
                    i += 1;
                }
            }
            Some(other) => return Err(format!("praxis gh: unknown option {other}; gh's own arguments go after --")),
            None => return Err("praxis gh needs -- before gh's arguments".into()),
        }
    };
    if gh_args.is_empty() {
        return Err("praxis gh needs gh's arguments after --".into());
    }
    if what.is_some() == read_back.is_empty() {
        return Err("praxis gh: --write and --read-back go together".into());
    }
    let why = no_door(gh_args);
    say(w, &match what {
        Some(what) => format!("{what}: not written; {why}"),
        None => why,
    });
    Ok(NO_DOOR)
}

/// The in-job verbs. None when `cmd` is not one of them; else the status to exit with. A command line that
/// cannot be read runs nothing and exits 64.
pub fn command(cmd: &str, args: &[String], w: &mut dyn World) -> Option<i32> {
    let r = match cmd {
        "gh" => cmd_gh(args, w),
        "once" => cmd_once(args, w),
        "github" => cmd_github(args, w),
        "wait" => cmd_wait(args, w),
        _ => return None,
    };
    Some(r.unwrap_or_else(|e| {
        // One line: the usage is one `praxis help` away, not appended as a second block.
        say(w, &format!("{e}; nothing was run; usage: praxis help"));
        BAD_USAGE
    }))
}

/// The real world: child processes, the clock, sleeps scaled by `PRAXIS_WAIT_SCALE` (default 1), cake from
/// `PRAXIS_CAKE` (default `cake`), and the loop guard's ledger in the state dir (`PRAXIS_STATE`, default
/// ~/.local/state/praxis).
pub struct System {
    scale: f64,
    cake: String,
    state: Option<PathBuf>,
    per_minute: usize,
}

impl System {
    pub fn from_env() -> System {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        System {
            scale: var("PRAXIS_WAIT_SCALE").and_then(|v| v.parse::<f64>().ok()).filter(|s| s.is_finite() && *s >= 0.0).unwrap_or(1.0),
            cake: var("PRAXIS_CAKE").unwrap_or_else(|| "cake".into()),
            state: var("PRAXIS_STATE").map(PathBuf::from).or_else(|| var("HOME").map(|h| PathBuf::from(h).join(".local/state/praxis"))),
            per_minute: var("PRAXIS_GH_PER_MINUTE").and_then(|v| v.parse().ok()).unwrap_or(GH_PER_MINUTE),
        }
    }

    /// [`admit_call`] over `gh-calls` in the state dir, under an exclusive flock. The job is the calling
    /// process's parent: the job script, or the `praxis wait`/`praxis once` that runs the check.
    fn guard(&self) -> std::io::Result<Result<(), String>> {
        let dir = self.state.clone().ok_or_else(|| std::io::Error::other("no PRAXIS_STATE or HOME"))?;
        std::fs::create_dir_all(&dir)?;
        let mut f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("gh-calls"))?;
        f.lock()?;
        let mut text = String::new();
        f.read_to_string(&mut text)?;
        let job = std::os::unix::process::parent_id().to_string();
        match admit_call(&text, &job, clock::now_secs(), self.per_minute) {
            Ok(next) => {
                f.set_len(0)?;
                f.seek(SeekFrom::Start(0))?;
                f.write_all(next.as_bytes())?;
                Ok(Ok(()))
            }
            Err(why) => Ok(Err(why)),
        }
    }
}

impl World for System {
    fn run(&mut self, argv: &[String]) -> Answer {
        let Some((program, rest)) = argv.split_first() else {
            return Answer { code: BAD_USAGE, stdout: vec![], stderr: b"praxis: no command to run\n".to_vec() };
        };
        match Command::new(program).args(rest).output() {
            Ok(o) => Answer { code: o.status.code().unwrap_or_else(|| 128 + o.status.signal().unwrap_or(0)), stdout: o.stdout, stderr: o.stderr },
            Err(e) => Answer { code: 127, stdout: vec![], stderr: format!("praxis: could not start {program}: {e}\n").into_bytes() },
        }
    }
    fn sleep(&mut self, secs: u64) {
        std::thread::sleep(Duration::from_secs_f64(secs as f64 * self.scale));
    }
    fn now_secs(&self) -> u64 {
        clock::now_secs()
    }
    fn out(&mut self, bytes: &[u8]) {
        out::data(Stream::Out, bytes);
    }
    fn err(&mut self, bytes: &[u8]) {
        out::text(Stream::Err, bytes);
    }
    /// The child does not inherit praxis's stdout or stderr: both are piped and passed on line by line as they come,
    /// stderr as `Shown` lines (boundary 1), stdout as data (boundary 2: a JSON line re-escaped losslessly, any other
    /// line a `Shown`). Its stdin is still the job's. Its status is returned as before.
    fn exec(&mut self, argv: &[String]) -> i32 {
        let Some((program, rest)) = argv.split_first() else {
            return BAD_USAGE;
        };
        let mut child = match Command::new(program).args(rest).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(e) => {
                say(self, &format!("could not start {program}: {e}"));
                return 127;
            }
        };
        let err = child.stderr.take().map(|e| {
            std::thread::spawn(move || {
                for l in std::io::BufReader::new(e).split(b'\n') {
                    match l {
                        Ok(l) => out::text_line(Stream::Err, &l),
                        Err(_) => break,
                    }
                }
            })
        });
        if let Some(o) = child.stdout.take() {
            for l in std::io::BufReader::new(o).split(b'\n') {
                match l {
                    Ok(l) => out::data_line(Stream::Out, &l),
                    Err(_) => break,
                }
            }
        }
        if let Some(t) = err {
            let _ = t.join();
        }
        match child.wait() {
            Ok(s) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)),
            Err(e) => {
                say(self, &format!("could not wait for {program}: {e}"));
                127
            }
        }
    }
    fn cake(&self) -> String {
        self.cake.clone()
    }
    /// A ledger that cannot be kept (a sandboxed job may not write the state dir) does not stop the call: the
    /// guard is a cheap local check, cake keeps the budget. That is logged.
    fn count_call(&mut self) -> Result<(), String> {
        match self.guard() {
            Ok(r) => r,
            Err(e) => {
                say(self, &format!("could not count this job's GitHub calls ({e}); the call goes ahead uncounted, cake still keeps the budget"));
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Answers calls from a script and records everything; the clock stands at 1970-01-01T00:00:00Z.
    #[derive(Default)]
    struct Fake {
        answers: VecDeque<Answer>,
        calls: Vec<String>,
        sleeps: Vec<u64>,
        out: Vec<u8>,
        err: Vec<u8>,
        /// The loop guard refuses with this.
        looping: Option<String>,
        counted: usize,
    }

    impl World for Fake {
        fn run(&mut self, argv: &[String]) -> Answer {
            self.calls.push(argv.join(" "));
            self.answers.pop_front().unwrap_or_else(|| panic!("no answer scripted for {}", argv.join(" ")))
        }
        fn sleep(&mut self, secs: u64) {
            self.sleeps.push(secs);
        }
        fn now_secs(&self) -> u64 {
            0
        }
        fn out(&mut self, bytes: &[u8]) {
            self.out.extend_from_slice(bytes);
        }
        fn err(&mut self, bytes: &[u8]) {
            self.err.extend_from_slice(bytes);
        }
        fn exec(&mut self, argv: &[String]) -> i32 {
            let a = self.run(argv);
            self.out.extend_from_slice(&a.stdout);
            self.err.extend_from_slice(&a.stderr);
            a.code
        }
        fn cake(&self) -> String {
            "cake".into()
        }
        fn count_call(&mut self) -> Result<(), String> {
            match &self.looping {
                Some(why) => Err(why.clone()),
                None => {
                    self.counted += 1;
                    Ok(())
                }
            }
        }
    }

    impl Fake {
        fn with(answers: Vec<Answer>) -> Fake {
            Fake { answers: answers.into(), ..Default::default() }
        }
        fn log(&self) -> String {
            String::from_utf8_lossy(&self.err).into()
        }
    }

    fn ans(code: i32, out: &str, err: &str) -> Answer {
        Answer { code, stdout: out.as_bytes().to_vec(), stderr: err.as_bytes().to_vec() }
    }
    fn limited() -> Answer {
        ans(1, "", "HTTP 403: API rate limit exceeded for user ID 1. (https://docs.github.com/rest/overview/rate-limits-for-the-rest-api)\n")
    }
    fn argv(s: &str) -> Vec<String> {
        s.split(' ').map(String::from).collect()
    }
    /// One read of o/r#7 through cake.
    fn read7(w: &mut Fake) -> Option<Answer> {
        through_cake(w, &argv("gh read --github-repo o/r --pr 7 --json"), "cake gh read")
    }
    const READ7: &str = "cake gh read --github-repo o/r --pr 7 --json";

    #[test]
    fn rate_limit_refusals_are_told_from_other_errors() {
        for e in ["HTTP 403: API rate limit exceeded for user ID 1.", "You have exceeded a secondary rate limit", "GraphQL: API rate limit already exceeded (RATE_LIMITED)", "HTTP 429: Too Many Requests"] {
            assert!(rate_limited(e.as_bytes()), "{e}");
        }
        for e in ["HTTP 404: Not Found", "HTTP 502: Bad Gateway", "GraphQL: Could not resolve to a PullRequest", ""] {
            assert!(!rate_limited(e.as_bytes()), "{e}");
        }
    }

    #[test]
    fn a_rate_limited_call_waits_a_minute_logs_why_and_retries() {
        let mut w = Fake::with(vec![limited(), limited(), ans(0, "answer\n\n", "")]);
        let a = read7(&mut w).expect("GitHub answered");
        assert_eq!(a, ans(0, "answer\n\n", ""));
        assert_eq!(w.calls, vec![READ7; 3], "through cake, never raw gh");
        assert_eq!(w.counted, 1, "retries of one call are one call to the loop guard");
        assert_eq!(w.sleeps, vec![60, 60], "one wait of a minute per refusal");
        let log = w.log();
        let waits: Vec<&str> = log.lines().collect();
        assert_eq!(waits.len(), 2, "{log}");
        assert_eq!(waits[0], "praxis: waiting: GitHub's rate limit refused cake gh read (HTTP 403: API rate limit exceeded for user ID 1. (https://docs.github.com/rest/overview/rate-limits-for-the-rest-api)); retry 1 of 30; next look in 60 s (at 00:01:00Z)");
        assert!(waits[1].contains("; retry 2 of 30; next look in 60 s (at "), "{log}");
    }

    #[test]
    fn a_call_refused_every_time_gives_up_after_30_retries_and_says_nothing_changed() {
        let mut w = Fake::with(vec![limited(); 31]);
        assert_eq!(read7(&mut w), None);
        assert_eq!(w.calls.len(), 31, "the first try and 30 retries");
        assert_eq!(w.sleeps, vec![60; 30], "a minute before each retry, none after the last");
        let log = w.log();
        assert_eq!(log.lines().filter(|l| l.starts_with("praxis: waiting: ")).count(), 30, "every wait is logged: {log}");
        assert_eq!(log.lines().last(), Some("praxis: gave up on cake gh read: GitHub's rate limit refused it 31 times over 30 minutes; this call changed nothing"));
    }

    #[test]
    fn any_other_error_is_returned_at_once() {
        let mut w = Fake::with(vec![ans(1, "{\"message\":\"Not Found\"}\n", "HTTP 404: Not Found\n")]);
        assert_eq!(read7(&mut w), Some(ans(1, "{\"message\":\"Not Found\"}\n", "HTTP 404: Not Found\n")));
        assert!(w.sleeps.is_empty() && w.err.is_empty());
        // cake could not read the rate limit first: it sent nothing, and it is not a refusal to wait out
        let unread = ans(1, "", "Error: cake gh read: could not read GitHub's rate limit (HTTP 502); nothing was sent\n");
        let mut w = Fake::with(vec![unread.clone()]);
        assert_eq!(read7(&mut w), Some(unread));
        assert!(w.sleeps.is_empty() && w.calls.len() == 1);
    }

    /// A write through a cake write verb (a fixture: which verb does not matter to the rule).
    fn merge() -> Vec<String> {
        argv("land --github-repo o/r --prs 7 --apply")
    }
    fn read_back() -> Vec<String> {
        argv("is-merged o/r 7")
    }

    #[test]
    fn a_write_that_answered_with_an_error_but_happened_is_done() {
        // cake 10e: 243 merged although the merge call answered with an error.
        let mut w = Fake::with(vec![ans(1, "", "HTTP 502: Bad Gateway\n"), ans(0, "", "praxis: o/r#7 is merged\n")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), 0);
        assert_eq!(w.calls, vec!["cake land --github-repo o/r --prs 7 --apply", "is-merged o/r 7"], "the state is read once, after the error");
        assert_eq!(w.log(), "HTTP 502: Bad Gateway\npraxis: merge o/r#7: GitHub answered with an error (cake exit 1); reading GitHub's state before calling it failed\npraxis: o/r#7 is merged\npraxis: merge o/r#7: done after all: GitHub's state shows it despite the error\n");
    }

    #[test]
    fn a_write_that_answered_with_an_error_and_did_not_happen_is_failed() {
        let mut w = Fake::with(vec![ans(1, "", "HTTP 502: Bad Gateway\n"), ans(1, "", "")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), 1);
        assert!(w.log().ends_with("praxis: merge o/r#7: failed: GitHub's state shows it was not done\n"), "{}", w.log());
    }

    #[test]
    fn a_write_whose_state_cannot_be_read_is_unknown_not_failed() {
        let mut w = Fake::with(vec![ans(1, "", "HTTP 502: Bad Gateway\n"), ans(2, "", "HTTP 500\n")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), 2);
        assert!(w.log().ends_with("praxis: merge o/r#7: unknown: GitHub answered with an error and its state could not be read (check exit 2); it may or may not have happened\n"), "{}", w.log());
    }

    #[test]
    fn a_write_that_succeeds_reads_nothing_back() {
        let mut w = Fake::with(vec![ans(0, "merged\n", "")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), 0);
        assert_eq!((w.calls.len(), w.out.as_slice(), w.err.as_slice()), (1, &b"merged\n"[..], &b""[..]));
    }

    #[test]
    fn a_write_the_rate_limit_refused_is_read_back_and_never_sent_again() {
        // `cake land` merged, then the limit refused its branch delete: sending it again could act twice.
        let mut w = Fake::with(vec![limited(), ans(0, "", "praxis: o/r#7 is merged\n")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), 0);
        assert_eq!(w.calls, vec!["cake land --github-repo o/r --prs 7 --apply", "is-merged o/r 7"], "sent once, then the state is read");
        assert!(w.sleeps.is_empty(), "a write does not wait out the limit to send again");
        assert!(w.log().ends_with("praxis: merge o/r#7: done after all: GitHub's state shows it despite the error\n"), "{}", w.log());
        // the state shows it not done: failed, and still sent once
        let mut w = Fake::with(vec![limited(), ans(1, "", "")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), 1);
        assert_eq!(w.calls.iter().filter(|c| c.starts_with("cake land ")).count(), 1);
    }

    #[test]
    fn a_command_line_that_cannot_be_read_runs_nothing() {
        for bad in ["", "pr view 7", "--write x -- pr merge 7", "--read-back true -- pr merge 7", "--", "--bogus -- api user"] {
            let mut w = Fake::default();
            let args: Vec<String> = bad.split(' ').filter(|s| !s.is_empty()).map(String::from).collect();
            assert_eq!(command("gh", &args, &mut w), Some(BAD_USAGE), "{bad:?}");
            assert!(w.calls.is_empty(), "{bad:?} ran {:?}", w.calls);
        }
        assert_eq!(command("list", &[], &mut Fake::default()), None, "not an in-job verb");
    }

    #[test]
    fn once_skips_work_that_is_already_done() {
        let mut w = Fake::with(vec![ans(0, "", "praxis: o/r#7 is merged\n")]);
        assert_eq!(once(&mut w, "merge o/r#7", &argv("is-merged o/r 7"), &argv("merge o/r 7")), 0);
        assert_eq!(w.calls, vec!["is-merged o/r 7"], "the work is not run");
        assert_eq!(w.log(), "praxis: o/r#7 is merged\npraxis: merge o/r#7: already done; skipped\n");
    }

    #[test]
    fn once_does_work_that_is_not_done_and_returns_its_status() {
        let mut w = Fake::with(vec![ans(1, "", ""), ans(3, "out\n", "")]);
        assert_eq!(once(&mut w, "merge o/r#7", &argv("is-merged o/r 7"), &argv("merge o/r 7")), 3);
        assert_eq!(w.calls, vec!["is-merged o/r 7", "merge o/r 7"]);
        assert_eq!((w.out.as_slice(), w.log().as_str()), (&b"out\n"[..], "praxis: merge o/r#7: not done yet; doing it\n"));
    }

    #[test]
    fn once_does_nothing_when_it_cannot_tell() {
        let mut w = Fake::with(vec![ans(75, "", "")]);
        assert_eq!(once(&mut w, "merge o/r#7", &argv("is-merged o/r 7"), &argv("merge o/r 7")), 2);
        assert_eq!(w.calls.len(), 1, "the work is not run");
        assert!(w.log().contains("merge o/r#7: could not tell whether it is already done (check exit 75); not done, so a re-run cannot do it twice"), "{}", w.log());
    }

    #[test]
    fn the_github_checks_read_githubs_state() {
        let read = "cake gh read --github-repo o/r --pr 7 --json";
        let pr = |state: &str| ans(0, &format!("{{\"prs\":[{{\"number\":7,\"state\":\"{state}\"}}],\"heads\":[]}}"), "");
        for (answer, want) in [(pr("MERGED"), Verdict::Yes), (pr("OPEN"), Verdict::No), (pr("CLOSED"), Verdict::No), (ans(0, "", ""), Verdict::Unknown(2)), (ans(0, "{\"prs\":[]}", ""), Verdict::Unknown(2)), (ans(1, "", "HTTP 500\n"), Verdict::Unknown(2))] {
            let mut w = Fake::with(vec![answer]);
            assert_eq!(merged(&mut w, "o/r", "7"), want);
            assert_eq!(w.calls, vec![read]);
        }
        let reviews = "{\"prs\":[{\"number\":7,\"reviews\":[{\"login\":\"someone\",\"url\":\"u0\"},{\"login\":\"bdelanghe\",\"url\":\"https://github.com/o/r/pull/7#pullrequestreview-1\"}]}]}";
        let mut w = Fake::with(vec![ans(0, reviews, "")]);
        assert_eq!(reviewed(&mut w, "o/r", "7", "BDelanghe"), Verdict::Yes, "any case");
        assert_eq!(w.calls, vec![read]);
        assert_eq!(w.log(), "praxis: o/r#7 already has a review by BDelanghe: https://github.com/o/r/pull/7#pullrequestreview-1\n");
        assert_eq!(reviewed(&mut Fake::with(vec![ans(0, reviews, "")]), "o/r", "7", "me"), Verdict::No);
        let mut w = Fake::default();
        assert_eq!(reviewed(&mut w, "o/r", "7", "x\") or (true"), Verdict::Unknown(2), "not a login");
        assert!(w.calls.is_empty());
        let mut w = Fake::with(vec![ans(0, "{\"prs\":[],\"heads\":[{\"head\":\"wip/x\",\"open\":[{\"number\":8,\"url\":\"https://github.com/o/r/pull/8\"}]}]}", "")]);
        assert_eq!(pr_open(&mut w, "o/r", "wip/x"), Verdict::Yes);
        assert_eq!(w.calls, vec!["cake gh read --github-repo o/r --head wip/x --json"]);
        assert_eq!(w.log(), "praxis: wip/x already has a pull request: https://github.com/o/r/pull/8\n");
        assert_eq!(pr_open(&mut Fake::with(vec![ans(0, "{\"heads\":[{\"head\":\"wip/x\",\"open\":[]}]}", "")]), "o/r", "wip/x"), Verdict::No);
        assert_eq!(merged(&mut Fake::with(vec![limited(); 31]), "o/r", "7"), Verdict::Unknown(GAVE_UP), "the rate limit never let it read");
    }

    #[test]
    fn every_github_call_goes_through_cake() {
        // reads as one `cake gh read`: never gh itself
        let mut w = Fake::with(vec![ans(0, "{\"prs\":[{\"state\":\"MERGED\"}]}", ""), ans(0, "{\"prs\":[{\"state\":\"OPEN\"}]}", "")]);
        assert_eq!(command("github", &argv("merged o/r 7"), &mut w), Some(0));
        assert_eq!(command("github", &argv("merged o/r 7"), &mut w), Some(1));
        assert_eq!(w.calls, vec![READ7; 2]);
        assert_eq!(w.counted, 2, "each call is counted by the loop guard");
    }

    #[test]
    fn a_raw_gh_call_or_write_is_refused_naming_that_cake_has_no_write_verb_for_it() {
        // there is no `cake gh call`, and Praxis never falls back to raw gh
        for line in ["-- api user", "-- pr merge 7 --repo o/r --squash", "--write merge-o/r#7 --read-back praxis github merged o/r 7 -- pr merge 7 --repo o/r", "-- api -X POST repos/o/r/pulls/7/reviews", "-- pr create --head wip/x"] {
            let mut w = Fake::default();
            assert_eq!(command("gh", &argv(line), &mut w), Some(NO_DOOR), "{line}");
            assert!(w.calls.is_empty() && w.counted == 0, "{line}: nothing ran: {:?}", w.calls);
            let log = w.log();
            assert!(log.contains("no narrow cake write verb does this yet (there is no `cake gh call`") && log.ends_with("Praxis does not fall back to raw gh, so nothing was sent to GitHub\n"), "{log}");
        }
        let mut w = Fake::default();
        command("gh", &argv("--write merge-o/r#7 --read-back c -- pr merge 7"), &mut w);
        assert!(w.log().starts_with("praxis: merge-o/r#7: not written; `gh pr merge` refused: "), "{}", w.log());
    }

    #[test]
    fn many_pull_requests_are_one_read() {
        let answer = "{\"prs\":[{\"number\":7,\"state\":\"MERGED\"},{\"number\":8,\"state\":\"OPEN\"},{\"number\":9,\"state\":\"CLOSED\"}],\"heads\":[]}";
        let mut w = Fake::with(vec![ans(0, answer, "")]);
        assert_eq!(command("github", &argv("prs o/r 7 8 9"), &mut w), Some(0));
        assert_eq!(w.calls, vec!["cake gh read --github-repo o/r --pr 7 --pr 8 --pr 9 --json"], "one call for three");
        assert_eq!(String::from_utf8_lossy(&w.out), "{\"number\":7,\"state\":\"MERGED\"}\n{\"number\":8,\"state\":\"OPEN\"}\n{\"number\":9,\"state\":\"CLOSED\"}\n");
        let mut w = Fake::with(vec![ans(0, "{\"prs\":[{\"number\":7}]}", "")]);
        assert_eq!(command("github", &argv("prs o/r 7 8"), &mut w), Some(2), "a pull request left out of the answer cannot be told");
        for bad in ["prs o/r", "prs o/r 7 x", "prs or 7"] {
            let mut w = Fake::default();
            assert_eq!(command("github", &argv(bad), &mut w), Some(BAD_USAGE), "{bad}");
            assert!(w.calls.is_empty());
        }
    }

    #[test]
    fn a_tight_loop_is_refused_before_anything_is_sent() {
        let mut w = Fake { looping: Some("this job made 10 GitHub calls in the last minute, which is a loop".into()), ..Default::default() };
        assert_eq!(command("github", &argv("merged o/r 7"), &mut w), Some(GAVE_UP));
        assert_eq!(command("github", &argv("prs o/r 7 8"), &mut w), Some(GAVE_UP));
        assert!(w.calls.is_empty(), "nothing went to cake: {:?}", w.calls);
        assert!(w.log().starts_with("praxis: cake gh read refused: this job made 10 GitHub calls in the last minute, which is a loop; nothing was sent to GitHub\n"), "{}", w.log());
    }

    #[test]
    fn the_loop_guard_counts_one_jobs_calls_in_the_last_minute() {
        let mut ledger = String::new();
        for t in 0..10 {
            ledger = admit_call(&ledger, "41", 1000 + t, 10).expect("ten calls in a minute are not a loop");
        }
        let why = admit_call(&ledger, "41", 1010, 10).unwrap_err();
        assert!(why.contains("made 10 GitHub calls in the last minute") && why.contains("praxis wait --every 60") && why.contains("praxis once"), "{why}");
        assert!(admit_call(&ledger, "42", 1010, 10).is_ok(), "another job is counted on its own");
        let later = admit_call(&ledger, "41", 1060, 10).expect("the oldest call is a minute old");
        assert_eq!(later.lines().count(), 10, "calls older than a minute are dropped: {later}");
        assert!(admit_call("garbage\n41 x\n", "41", 5, 1).is_ok(), "lines that do not read are dropped");
    }

    #[test]
    fn without_cake_or_its_verb_nothing_is_sent_and_the_verb_is_named() {
        let mut w = Fake::with(vec![ans(127, "", "praxis: could not start cake: No such file or directory (os error 2)\n")]);
        assert_eq!(command("github", &argv("merged o/r 7"), &mut w), Some(GAVE_UP));
        assert_eq!(w.calls, vec![READ7], "no fallback to raw gh");
        assert_eq!(w.log(), "praxis: cake gh read needs `cake gh read` (bdelanghe/cake), the fleet's door to GitHub, and cake is not installed; Praxis does not fall back to raw gh, so nothing was sent to GitHub\n");
        let mut w = Fake::with(vec![ans(1, "", "Error: usage: cake <verb> [--repo R]\n")]);
        assert_eq!(merged(&mut w, "o/r", "7"), Verdict::Unknown(GAVE_UP));
        assert_eq!(w.calls.len(), 1);
        assert!(w.log().contains("cake gh read needs `cake gh read` (bdelanghe/cake), the fleet's door to GitHub, and cake has no such verb"), "{}", w.log());
    }

    #[test]
    fn a_call_cake_refuses_for_the_shared_budget_is_not_retried_and_says_when_it_resets() {
        // cake budget keeps the last 1500 of each pool for runs under the owner's key; a background read inside it is 75
        let spent = "cake gh read: the shared GitHub budget is spent: wait: graphql 1500 of 5000 left; the last 1500 are kept for runs under the owner's key; resets 19:00 UTC (in 42 min); nothing was sent\n";
        let mut w = Fake::with(vec![ans(75, "", spent)]);
        assert_eq!(merged(&mut w, "o/r", "7"), Verdict::Unknown(GAVE_UP));
        assert_eq!(w.calls, vec![READ7], "no retry: nothing was sent");
        assert!(w.sleeps.is_empty());
        let log = w.log();
        assert!(log.starts_with(spent) && log.contains("resets 19:00 UTC (in 42 min)"), "{log}");
        assert!(log.ends_with("praxis: cake gh read refused by cake for the shared hourly GitHub budget; nothing was sent to GitHub\n"), "{log}");
        let mut w = Fake::with(vec![ans(75, "", spent)]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), GAVE_UP);
        assert_eq!(w.calls.len(), 1, "no retry and no read-back: nothing was sent");
        assert!(w.log().ends_with("praxis: merge o/r#7: not written; nothing reached GitHub, so nothing was changed\n"), "{}", w.log());
    }

    #[test]
    fn once_and_github_command_lines_that_cannot_be_read_run_nothing() {
        for (cmd, bad) in [("once", "--done-if c -- act"), ("once", "--what w -- act"), ("once", "--what w --done-if c --"), ("once", "--what w --done-if c"), ("github", "merged o/r x"), ("github", "merged or 7"), ("github", "closed o/r 7"), ("github", "reviewed o/r 7")] {
            let mut w = Fake::default();
            let args: Vec<String> = bad.split(' ').map(String::from).collect();
            assert_eq!(command(cmd, &args, &mut w), Some(BAD_USAGE), "{cmd} {bad}");
            assert!(w.calls.is_empty(), "{cmd} {bad} ran {:?}", w.calls);
        }
    }

    #[test]
    fn every_wait_says_its_reason_and_when_it_looks_again() {
        let mut w = Fake::with(vec![ans(1, "", ""), ans(1, "", ""), ans(0, "", "")]);
        assert_eq!(wait_until(&mut w, "checks of abc123 to pass", 20, 5, &argv("checks-pass abc123")), 0);
        assert_eq!(w.calls.len(), 3);
        assert_eq!(w.sleeps, vec![20, 20]);
        assert_eq!(
            w.log(),
            "praxis: waiting: checks of abc123 to pass; look 1 of 5 said not yet; next look in 20 s (at 00:00:20Z)\n\
             praxis: waiting: checks of abc123 to pass; look 2 of 5 said not yet; next look in 20 s (at 00:00:20Z)\n\
             praxis: checks of abc123 to pass: done (look 3 of 5)\n"
        );
    }

    #[test]
    fn a_wait_that_runs_out_of_looks_says_so_and_does_not_sleep_after_the_last() {
        let mut w = Fake::with(vec![ans(1, "", ""); 3]);
        assert_eq!(wait_until(&mut w, "GitHub to say o/r#7 can merge", 60, 3, &argv("mergeable o/r 7")), GAVE_UP);
        assert_eq!(w.sleeps, vec![60, 60]);
        assert!(w.log().ends_with("praxis: GitHub to say o/r#7 can merge: gave up waiting: still not done after 3 looks over 120 s\n"), "{}", w.log());
    }

    #[test]
    fn a_check_that_fails_stops_the_wait_with_its_status() {
        let mut w = Fake::with(vec![ans(1, "", ""), ans(4, "", "o/r#7 conflicts with main\n")]);
        assert_eq!(wait_until(&mut w, "GitHub to say o/r#7 can merge", 60, 10, &argv("mergeable o/r 7")), 4);
        assert_eq!(w.sleeps, vec![60]);
        assert!(w.log().ends_with("o/r#7 conflicts with main\npraxis: GitHub to say o/r#7 can merge: stopped waiting: the check exited 4, neither done (0) nor not yet (1)\n"), "{}", w.log());
    }

    #[test]
    fn a_rate_limit_wait_is_the_same_logged_wait() {
        // a GitHub call waits through the same `wait` as praxis wait: one line shape for every wait in a run.
        let mut w = Fake::with(vec![limited(), ans(0, "", "")]);
        assert!(read7(&mut w).is_some());
        let line = w.log();
        assert!(line.starts_with("praxis: waiting: ") && line.trim_end().ends_with("next look in 60 s (at 00:01:00Z)"), "{line}");
    }

    #[test]
    fn wait_command_lines_that_cannot_be_read_run_nothing() {
        for bad in ["--every 20 --max 3 -- c", "--reason r --max 3 -- c", "--reason r --every 20 -- c", "--reason r --every 0 --max 3 -- c", "--reason r --every 20 --max 0 -- c", "--reason r --every x --max 3 -- c", "--reason r --every 20 --max 3 --", "--reason r --every 20 --max 3 c", "--reason"] {
            let mut w = Fake::default();
            let args: Vec<String> = bad.split(' ').map(String::from).collect();
            assert_eq!(command("wait", &args, &mut w), Some(BAD_USAGE), "{bad}");
            assert!(w.calls.is_empty() && w.sleeps.is_empty(), "{bad}");
        }
    }

    #[test]
    fn every_log_line_is_one_shown_line() {
        // A reason, a work description or an option with a newline or a bidi control stays one visible line.
        let mut w = Fake::default();
        say(&mut w, "merge\u{202E} o/r#7\nforged: done");
        assert_eq!(w.log(), "praxis: merge\\u{202E} o/r#7\\u{000A}forged: done\n");
        // A child's output is copied line by line, each escaped, without praxis's prefix.
        let mut w = Fake::with(vec![ans(1, "a\u{2028}b\n", "c\u{1b}[2Jd\r\n")]);
        assert_eq!(check(&mut w, &argv("is-merged o/r 7")), Verdict::No);
        assert_eq!(w.log(), "a\\u{2028}b\nc\\u{001B}[2Jd\n");
        // The usage error is one line naming where the usage is, not the usage block.
        let mut w = Fake::default();
        assert_eq!(command("once", &argv("--bogus\u{202E}"), &mut w), Some(BAD_USAGE));
        assert_eq!(w.log().matches('\n').count(), 1, "{}", w.log());
        assert!(w.log().contains("unknown option --bogus\\u{202E}") && w.log().ends_with("; nothing was run; usage: praxis help\n"), "{}", w.log());
    }

    #[test]
    fn a_rate_limit_reason_is_cut_whole_and_escaped() {
        let long = format!("HTTP 403: rate limit \u{202E}{}\n", "x".repeat(400));
        let l = first_line(long.as_bytes());
        assert!(l.contains("\\u{202E}") && !l.contains('\u{202E}') && l.ends_with('…') && l.chars().count() <= 160, "{l}");
    }
}
