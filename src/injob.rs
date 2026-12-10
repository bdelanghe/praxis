//! What Praxis gives a job to call (requirements/must-do.json, area in-job). A job is a bash script `praxis run`
//! starts; its glue stays thin and calls these praxis subcommands (a local job finds praxis in `PRAXIS_BIN`):
//! - `praxis gh -- <gh args>`: gh with GitHub's rate limit waited out: a refused call is logged, waited for a
//!   minute and tried again, up to 30 times; then it stops with 75 and says the call changed nothing.
//! - `praxis gh --write <what> --read-back <check...> -- <gh args>`: a write whose error answer is checked against
//!   GitHub's real state (the read-back) before it is called a failure.
//! - `praxis once --what <what> --done-if <check...> -- <command...>`: runs the command only when the check says
//!   the work is not done yet, so re-running a job that posts or merges is safe.
//! - `praxis github merged|reviewed|pr-open ...`: the checks for that, read from GitHub through `gh`.
//! - `praxis wait --reason <why> --every <s> --max <looks> -- <check...>`: looks until the check says done, and
//!   logs every wait with its reason and its next look, so a run never waits silently. `praxis run` flags in its
//!   summary any silence over a minute that no "next look in N s" line announced (run.rs).
//!
//! A check is any command: exit 0 yes, 1 no, anything else cannot tell. Everything logged goes to stderr with the
//! prefix `praxis: `, so `$(praxis gh -- ...)` captures only GitHub's answer. `PRAXIS_WAIT_SCALE` (for tests)
//! multiplies every sleep; the log still says the real interval.
use crate::clock;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::time::Duration;

/// Retries after a rate-limit refusal, one a minute: half an hour in all.
pub const GH_RETRIES: u32 = 30;
pub const GH_EVERY_S: u64 = 60;
/// The status of a call GitHub refused every time for its rate limit (EX_TEMPFAIL): it changed nothing.
pub const GAVE_UP: i32 = 75;
/// The status of a command line that cannot be read (EX_USAGE): nothing was run.
pub const BAD_USAGE: i32 = 64;

pub const USAGE: &str = "in a job (logs go to stderr, answers to stdout):
  praxis gh -- <gh args>                       gh, with GitHub's rate limit waited out (each wait logged)
  praxis gh --write WHAT --read-back <check...> -- <gh args>
        on an error answer, <check> reads GitHub's state: 0 done after all, 1 failed, 2 unknown
  praxis once --what WHAT --done-if <check...> -- <command...>
        0 skipped (already done), the command's own status when it ran, 2 when it could not tell (nothing done)
  praxis github merged OWNER/REPO PR           the pull request is merged
  praxis github reviewed OWNER/REPO PR LOGIN   it has a review by LOGIN (any case)
  praxis github pr-open OWNER/REPO BRANCH      an open pull request has that head branch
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
    /// Bytes for the job's stdout.
    fn out(&mut self, bytes: &[u8]);
    /// Bytes for the job's stderr (its log).
    fn err(&mut self, bytes: &[u8]);
    /// Runs argv to its end on the job's own stdout and stderr; its status.
    fn exec(&mut self, argv: &[String]) -> i32;
}

/// One log line.
pub fn say(w: &mut dyn World, line: &str) {
    w.err(format!("praxis: {line}\n").as_bytes());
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

fn first_line(b: &[u8]) -> String {
    String::from_utf8_lossy(b).lines().next().unwrap_or("").chars().take(160).collect()
}

/// `gh <args>`, with GitHub's rate limit waited out. Some(gh's own answer) once GitHub answers anything but a
/// rate-limit refusal; None when it refused the first try and 30 retries a minute apart (logged: nothing changed).
pub fn gh(w: &mut dyn World, args: &[String]) -> Option<Answer> {
    let argv: Vec<String> = std::iter::once("gh".to_string()).chain(args.iter().cloned()).collect();
    let call = argv.iter().take(3).cloned().collect::<Vec<_>>().join(" ");
    let mut retry = 0;
    loop {
        let a = w.run(&argv);
        if a.code == 0 || !rate_limited(&a.stderr) {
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

/// Runs a check with everything it prints sent to the log, and reads its verdict.
pub fn check(w: &mut dyn World, argv: &[String]) -> Verdict {
    let a = w.run(argv);
    w.err(&a.stdout);
    w.err(&a.stderr);
    Verdict::of(a.code)
}

/// A write through `gh`. A write GitHub answered with an error may still have happened (cake 10e: 243 merged
/// despite an error), so before it is called failed, `read_back` reads GitHub's real state. Status: 0 done (at
/// once, or after all), 1 failed (the state shows it not done), 2 unknown (the state could not be read), 75 when
/// the rate limit refused every try (nothing changed, so nothing is read back).
pub fn gh_write(w: &mut dyn World, what: &str, read_back: &[String], args: &[String]) -> i32 {
    let Some(a) = gh(w, args) else {
        say(w, &format!("{what}: not written; GitHub's rate limit refused every try, so nothing was changed"));
        return GAVE_UP;
    };
    w.out(&a.stdout);
    w.err(&a.stderr);
    if a.code == 0 {
        return 0;
    }
    say(w, &format!("{what}: GitHub answered with an error (gh exit {}); reading GitHub's state before calling it failed", a.code));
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

/// The first line GitHub answered through `gh <args>`: Ok(None) for an empty answer, Err(verdict) when it could
/// not be read (gh's error is logged).
fn gh_line(w: &mut dyn World, args: &[String]) -> Result<Option<String>, Verdict> {
    let a = gh(w, args).ok_or(Verdict::Unknown(GAVE_UP))?;
    if a.code != 0 {
        w.err(&a.stderr);
        return Err(Verdict::Unknown(2));
    }
    Ok(String::from_utf8_lossy(&a.stdout).lines().map(str::trim).find(|l| !l.is_empty()).map(String::from))
}

/// The pull request is merged.
pub fn merged(w: &mut dyn World, repo: &str, pr: &str) -> Verdict {
    match gh_line(w, &strings(&["pr", "view", pr, "--repo", repo, "--json", "state", "--jq", ".state"])) {
        Ok(Some(s)) if s == "MERGED" => {
            say(w, &format!("{repo}#{pr} is merged"));
            Verdict::Yes
        }
        Ok(Some(s)) if s == "OPEN" || s == "CLOSED" => Verdict::No,
        Ok(_) => Verdict::Unknown(2),
        Err(v) => v,
    }
}

/// The pull request has a review by `login`, compared in any case (POST-signed-reviews: one review per login).
pub fn reviewed(w: &mut dyn World, repo: &str, pr: &str, login: &str) -> Verdict {
    if login.is_empty() || !login.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        say(w, &format!("{login:?} is not a GitHub login"));
        return Verdict::Unknown(2);
    }
    let jq = format!(".[] | select((.user.login | ascii_downcase) == \"{}\") | .html_url", login.to_ascii_lowercase());
    match gh_line(w, &strings(&["api", "--paginate", &format!("repos/{repo}/pulls/{pr}/reviews"), "--jq", &jq])) {
        Ok(Some(url)) => {
            say(w, &format!("{repo}#{pr} already has a review by {login}: {url}"));
            Verdict::Yes
        }
        Ok(None) => Verdict::No,
        Err(v) => v,
    }
}

/// An open pull request has `head` as its head branch (cake: "already has a pull request: skipped").
pub fn pr_open(w: &mut dyn World, repo: &str, head: &str) -> Verdict {
    match gh_line(w, &strings(&["pr", "list", "--repo", repo, "--head", head, "--state", "open", "--json", "url", "--jq", ".[0].url // empty"])) {
        Ok(Some(url)) => {
            say(w, &format!("{head} already has a pull request: {url}"));
            Verdict::Yes
        }
        Ok(None) => Verdict::No,
        Err(v) => v,
    }
}

/// `praxis once --what WHAT --done-if <check...> -- <command...>`: the check ends at the first `--`, so the
/// command may hold its own (`praxis gh --write ... -- ...`).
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
        _ => return Err("praxis github: merged OWNER/REPO PR | reviewed OWNER/REPO PR LOGIN | pr-open OWNER/REPO BRANCH".into()),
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
    match (what, read_back.is_empty()) {
        (Some(what), false) => Ok(gh_write(w, &what, &read_back, gh_args)),
        (None, true) => Ok(match gh(w, gh_args) {
            Some(a) => {
                w.out(&a.stdout);
                w.err(&a.stderr);
                a.code
            }
            None => GAVE_UP,
        }),
        _ => Err("praxis gh: --write and --read-back go together".into()),
    }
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
        say(w, &format!("{e}; nothing was run\n{USAGE}"));
        BAD_USAGE
    }))
}

/// The real world: child processes, the clock, and sleeps scaled by `PRAXIS_WAIT_SCALE` (default 1).
pub struct System {
    scale: f64,
}

impl System {
    pub fn from_env() -> System {
        System { scale: std::env::var("PRAXIS_WAIT_SCALE").ok().and_then(|v| v.parse::<f64>().ok()).filter(|s| s.is_finite() && *s >= 0.0).unwrap_or(1.0) }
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
        let mut o = std::io::stdout().lock();
        let _ = o.write_all(bytes).and_then(|_| o.flush());
    }
    fn err(&mut self, bytes: &[u8]) {
        let mut e = std::io::stderr().lock();
        let _ = e.write_all(bytes).and_then(|_| e.flush());
    }
    fn exec(&mut self, argv: &[String]) -> i32 {
        let Some((program, rest)) = argv.split_first() else {
            return BAD_USAGE;
        };
        match Command::new(program).args(rest).status() {
            Ok(s) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)),
            Err(e) => {
                say(self, &format!("could not start {program}: {e}"));
                127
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
        let a = gh(&mut w, &argv("api user")).expect("GitHub answered");
        assert_eq!(a, ans(0, "answer\n\n", ""));
        assert_eq!(w.calls, vec!["gh api user"; 3]);
        assert_eq!(w.sleeps, vec![60, 60], "one wait of a minute per refusal");
        let log = w.log();
        let waits: Vec<&str> = log.lines().collect();
        assert_eq!(waits.len(), 2, "{log}");
        assert_eq!(waits[0], "praxis: waiting: GitHub's rate limit refused gh api user (HTTP 403: API rate limit exceeded for user ID 1. (https://docs.github.com/rest/overview/rate-limits-for-the-rest-api)); retry 1 of 30; next look in 60 s (at 00:01:00Z)");
        assert!(waits[1].contains("; retry 2 of 30; next look in 60 s (at "), "{log}");
    }

    #[test]
    fn a_call_refused_every_time_gives_up_after_30_retries_and_says_nothing_changed() {
        let mut w = Fake::with(vec![limited(); 31]);
        assert_eq!(gh(&mut w, &argv("api user")), None);
        assert_eq!(w.calls.len(), 31, "the first try and 30 retries");
        assert_eq!(w.sleeps, vec![60; 30], "a minute before each retry, none after the last");
        let log = w.log();
        assert_eq!(log.lines().filter(|l| l.starts_with("praxis: waiting: ")).count(), 30, "every wait is logged: {log}");
        assert_eq!(log.lines().last(), Some("praxis: gave up on gh api user: GitHub's rate limit refused it 31 times over 30 minutes; this call changed nothing"));
    }

    #[test]
    fn any_other_error_is_returned_at_once() {
        let mut w = Fake::with(vec![ans(1, "{\"message\":\"Not Found\"}\n", "HTTP 404: Not Found\n")]);
        assert_eq!(gh(&mut w, &argv("api nope")), Some(ans(1, "{\"message\":\"Not Found\"}\n", "HTTP 404: Not Found\n")));
        assert!(w.sleeps.is_empty() && w.err.is_empty());
    }

    fn merge() -> Vec<String> {
        argv("pr merge 7 --repo o/r --squash")
    }
    fn read_back() -> Vec<String> {
        argv("is-merged o/r 7")
    }

    #[test]
    fn a_write_that_answered_with_an_error_but_happened_is_done() {
        // cake 10e: 243 merged although the merge call answered with an error.
        let mut w = Fake::with(vec![ans(1, "", "HTTP 502: Bad Gateway\n"), ans(0, "", "praxis: o/r#7 is merged\n")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), 0);
        assert_eq!(w.calls, vec!["gh pr merge 7 --repo o/r --squash", "is-merged o/r 7"], "the state is read once, after the error");
        assert_eq!(w.log(), "HTTP 502: Bad Gateway\npraxis: merge o/r#7: GitHub answered with an error (gh exit 1); reading GitHub's state before calling it failed\npraxis: o/r#7 is merged\npraxis: merge o/r#7: done after all: GitHub's state shows it despite the error\n");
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
    fn a_write_the_rate_limit_always_refused_changed_nothing_and_is_not_read_back() {
        let mut w = Fake::with(vec![limited(); 31]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &read_back(), &merge()), GAVE_UP);
        assert!(w.calls.iter().all(|c| c.starts_with("gh pr merge")), "no read-back: a refused call did nothing");
        assert!(w.log().ends_with("praxis: merge o/r#7: not written; GitHub's rate limit refused every try, so nothing was changed\n"), "{}", w.log());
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
        let view = "gh pr view 7 --repo o/r --json state --jq .state";
        for (answer, want) in [(ans(0, "MERGED\n", ""), Verdict::Yes), (ans(0, "OPEN\n", ""), Verdict::No), (ans(0, "CLOSED\n", ""), Verdict::No), (ans(0, "", ""), Verdict::Unknown(2)), (ans(1, "", "HTTP 500\n"), Verdict::Unknown(2))] {
            let mut w = Fake::with(vec![answer]);
            assert_eq!(merged(&mut w, "o/r", "7"), want);
            assert_eq!(w.calls, vec![view]);
        }
        let mut w = Fake::with(vec![ans(0, "https://github.com/o/r/pull/7#pullrequestreview-1\n", "")]);
        assert_eq!(reviewed(&mut w, "o/r", "7", "BDelanghe"), Verdict::Yes);
        assert_eq!(w.calls, vec!["gh api --paginate repos/o/r/pulls/7/reviews --jq .[] | select((.user.login | ascii_downcase) == \"bdelanghe\") | .html_url"], "any case");
        assert_eq!(w.log(), "praxis: o/r#7 already has a review by BDelanghe: https://github.com/o/r/pull/7#pullrequestreview-1\n");
        assert_eq!(reviewed(&mut Fake::with(vec![ans(0, "", "")]), "o/r", "7", "me"), Verdict::No);
        let mut w = Fake::default();
        assert_eq!(reviewed(&mut w, "o/r", "7", "x\") or (true"), Verdict::Unknown(2), "a login cannot change the query");
        assert!(w.calls.is_empty());
        let mut w = Fake::with(vec![ans(0, "https://github.com/o/r/pull/8\n", "")]);
        assert_eq!(pr_open(&mut w, "o/r", "wip/x"), Verdict::Yes);
        assert_eq!(w.calls, vec!["gh pr list --repo o/r --head wip/x --state open --json url --jq .[0].url // empty"]);
        assert_eq!(pr_open(&mut Fake::with(vec![ans(0, "\n", "")]), "o/r", "wip/x"), Verdict::No);
        assert_eq!(merged(&mut Fake::with(vec![limited(); 31]), "o/r", "7"), Verdict::Unknown(GAVE_UP), "the rate limit never let it read");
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
        // praxis gh waits through the same `wait` as praxis wait: one line shape for every wait in a run.
        let mut w = Fake::with(vec![limited(), ans(0, "", "")]);
        assert!(gh(&mut w, &argv("api user")).is_some());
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
}
