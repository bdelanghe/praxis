//! What Praxis gives a job to call (requirements/must-do.json, area in-job). A job is a bash script `praxis run`
//! starts; its glue stays thin and calls these praxis subcommands (a local job finds praxis in `PRAXIS_BIN`):
//! - `praxis gh -- <gh args>`: gh with GitHub's rate limit waited out: a refused call is logged, waited for a
//!   minute and tried again, up to 30 times; then it stops with 75 and says the call changed nothing.
//! - `praxis gh --write <what> --read-back <check...> -- <gh args>`: a write whose error answer is checked against
//!   GitHub's real state (the read-back) before it is called a failure.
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
    fn merged() -> Vec<String> {
        argv("is-merged o/r 7")
    }

    #[test]
    fn a_write_that_answered_with_an_error_but_happened_is_done() {
        // cake 10e: 243 merged although the merge call answered with an error.
        let mut w = Fake::with(vec![ans(1, "", "HTTP 502: Bad Gateway\n"), ans(0, "", "praxis: o/r#7 is merged\n")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &merged(), &merge()), 0);
        assert_eq!(w.calls, vec!["gh pr merge 7 --repo o/r --squash", "is-merged o/r 7"], "the state is read once, after the error");
        assert_eq!(w.log(), "HTTP 502: Bad Gateway\npraxis: merge o/r#7: GitHub answered with an error (gh exit 1); reading GitHub's state before calling it failed\npraxis: o/r#7 is merged\npraxis: merge o/r#7: done after all: GitHub's state shows it despite the error\n");
    }

    #[test]
    fn a_write_that_answered_with_an_error_and_did_not_happen_is_failed() {
        let mut w = Fake::with(vec![ans(1, "", "HTTP 502: Bad Gateway\n"), ans(1, "", "")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &merged(), &merge()), 1);
        assert!(w.log().ends_with("praxis: merge o/r#7: failed: GitHub's state shows it was not done\n"), "{}", w.log());
    }

    #[test]
    fn a_write_whose_state_cannot_be_read_is_unknown_not_failed() {
        let mut w = Fake::with(vec![ans(1, "", "HTTP 502: Bad Gateway\n"), ans(2, "", "HTTP 500\n")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &merged(), &merge()), 2);
        assert!(w.log().ends_with("praxis: merge o/r#7: unknown: GitHub answered with an error and its state could not be read (check exit 2); it may or may not have happened\n"), "{}", w.log());
    }

    #[test]
    fn a_write_that_succeeds_reads_nothing_back() {
        let mut w = Fake::with(vec![ans(0, "merged\n", "")]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &merged(), &merge()), 0);
        assert_eq!((w.calls.len(), w.out.as_slice(), w.err.as_slice()), (1, &b"merged\n"[..], &b""[..]));
    }

    #[test]
    fn a_write_the_rate_limit_always_refused_changed_nothing_and_is_not_read_back() {
        let mut w = Fake::with(vec![limited(); 31]);
        assert_eq!(gh_write(&mut w, "merge o/r#7", &merged(), &merge()), GAVE_UP);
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
}
