//! Talking to chitin: queue an intent for Bobby's Touch ID, and report a result to the asker.
//! Arguments are built as argv vectors from fields. No shell string and no header parsing exist anywhere
//! on this path, so a parenthesis, quote or newline in a title is just data (the 2026-11-07 failure:
//! a parenthetical in the `# from:` header broke the report).
use crate::approval::{batch_text, intent_text_for, Batch};
use crate::env::{session_path, tool_dirs, BASE_VARS};
use crate::model::{Job, Mode, Run};
use anyhow::{anyhow, bail, Result};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// chitin's own text limit for a say is generous; stay well under it.
pub const REPORT_MAX: usize = 600;

/// Unicode general category Cf (format characters), whole: every range the UCD gives that category, generated from
/// Unicode 17.0.0 (`unicodedata.category(chr(c)) == 'Cf'` over every code point), not a pick of the ones known to
/// harm. Bidi controls, isolates, zero-width marks, the soft hyphen and tag characters are all in it.
const FORMAT_CHARS: &[(u32, u32)] = &[
    (0xAD, 0xAD),
    (0x600, 0x605),
    (0x61C, 0x61C),
    (0x6DD, 0x6DD),
    (0x70F, 0x70F),
    (0x890, 0x891),
    (0x8E2, 0x8E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// Default_Ignorable_Code_Point (Unicode 17.0.0 DerivedCoreProperties.txt), whole: code points a renderer may draw as
/// nothing even when they are not Cf, such as the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, the combining
/// grapheme joiner U+034F, the Khmer inherent vowels U+17B4/5, the Mongolian and standard variation selectors and the
/// reserved ignorables. Its Cf members are in `FORMAT_CHARS` too; listing them again changes nothing.
const DEFAULT_IGNORABLE: &[(u32, u32)] = &[
    (0xAD, 0xAD),
    (0x34F, 0x34F),
    (0x61C, 0x61C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// Does `c` change how text around it is shown rather than show itself? By category: Cc (`char::is_control`), Cf
/// (`FORMAT_CHARS`), the line and paragraph separators U+2028 and U+2029 (Zl, Zp), and every Default_Ignorable_Code_Point
/// (`DEFAULT_IGNORABLE`), which a renderer may draw as nothing.
pub fn hidden(c: char) -> bool {
    let u = c as u32;
    let any = |t: &[(u32, u32)]| t.iter().any(|&(lo, hi)| (lo..=hi).contains(&u));
    c.is_control() || u == 0x2028 || u == 0x2029 || any(FORMAT_CHARS) || any(DEFAULT_IGNORABLE)
}

/// Text as a reader can see it: every hidden character (`hidden`) becomes the visible `\u{XXXX}`, so none can move
/// the quotes around a title, reorder it, or end its line. `Shown` is the only way outside text reaches a reader.
fn shown(s: &str) -> String {
    escape(s, |_| false)
}

fn escape(s: &str, keep: impl Fn(char) -> bool) -> String {
    s.chars().map(|c| escape_char(c, &keep)).collect()
}

fn escape_char(c: char, keep: impl Fn(char) -> bool) -> String {
    if hidden(c) && !keep(c) { format!("\\u{{{:04X}}}", c as u32) } else { c.to_string() }
}

/// The length in bytes of an escape `\u{X…}` (4 to 6 uppercase hex digits, the form `escape_char` writes) at the start
/// of `s`, or None when `s` does not start with one. All of its bytes are ASCII, so the length is also its char count.
fn escape_at(s: &str) -> Option<usize> {
    let rest = s.strip_prefix("\\u{")?;
    let digits = rest.bytes().take_while(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b)).count();
    if (4..=6).contains(&digits) && rest.as_bytes().get(digits) == Some(&b'}') {
        Some(3 + digits + 1)
    } else {
        None
    }
}

/// `s` as cut units: an escape `\u{X…}` already in `s` (text that went through `Shown` once: a title formatted into an
/// `--ask`, a log line read back) is one unit, kept verbatim; every other character is one unit, escaped on its own.
fn escaped_units(s: &str) -> Vec<String> {
    let mut units = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        if let Some(n) = escape_at(rest) {
            units.push(rest[..n].to_string());
            i += n;
        } else {
            let c = rest.chars().next().expect("i is on a char boundary below s.len()");
            units.push(escape_char(c, |_| false));
            i += c.len_utf8();
        }
    }
    units
}

/// `s` escaped and cut to at most `max` characters, an ellipsis marking a cut. This is praxis's one cutter: every cut of
/// display text (`Shown::line`, `Shown::cut`, and through them `approval::one_line` and `ops::last_line`) goes through it.
/// Each character is escaped on its own and kept or dropped whole, and an escape already in `s` is kept or dropped whole
/// too (`escaped_units`), so a cut never falls inside a `\u{XXXX}` and never leaves a half escape that reads as text.
fn cut_escaped(s: &str, max: usize) -> String {
    let units = escaped_units(s);
    if units.iter().map(|u| u.chars().count()).sum::<usize>() <= max {
        return units.concat();
    }
    let (mut out, mut n) = (String::new(), 0);
    for u in units {
        let w = u.chars().count();
        if n + w > max.saturating_sub(1) {
            break;
        }
        out.push_str(&u);
        n += w;
    }
    out.push('…');
    out
}

/// Outside text (a job's title, why, effect or undo, a run id or name, a reason, an error, a URL) as a person reads it:
/// on a terminal, in an error, in a refusal, in chitin's `--ask`/`--why`/`--effect`/`--undo-how`, on the sign page.
/// Every hidden character (`hidden`: Cc, Cf, U+2028/2029, Default_Ignorable) is escaped as `\u{XXXX}`. There is no constructor that
/// skips the escape, so a format site that takes a `Shown` cannot be handed raw outside text; escaping is idempotent,
/// so a `Shown` made from text that already went through one reads the same.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Shown(String);

impl Shown {
    /// One line: every hidden character escaped, a newline too.
    pub fn new(s: &str) -> Shown {
        Shown(shown(s))
    }

    /// One line, runs of visible spaces made one, escaped and cut to `max` characters (an ellipsis marks a cut). Only
    /// whitespace that is not hidden is joined (a newline or U+2028 is escaped, as before); the cut keeps or drops each
    /// escape whole (`cut_escaped`), so it cannot uncover a hidden character or leave half an escape.
    pub fn line(s: &str, max: usize) -> Shown {
        let t = s.split(|c: char| c.is_whitespace() && !hidden(c)).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
        Shown(cut_escaped(&t, max))
    }

    /// One line, escaped and cut to `max` characters without joining spaces: each escape kept or dropped whole.
    pub fn cut(s: &str, max: usize) -> Shown {
        Shown(cut_escaped(s, max))
    }

    /// Several lines meant as lines (a review, a page of output): lines that are each already `Shown`, so each is one
    /// line with every hidden character escaped, joined with '\n'. This is the only way a `Shown` holds a newline, and
    /// it takes no `&str`: no constructor from raw text keeps one.
    pub fn join_lines(lines: &[Shown]) -> Shown {
        Shown(lines.iter().map(Shown::as_str).collect::<Vec<_>>().join("\n"))
    }

    /// A string literal of praxis's own. Not for outside text: it takes `&'static str` only.
    pub fn constant(s: &'static str) -> Shown {
        Shown::new(s)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for Shown {
    fn from(s: &str) -> Shown {
        Shown::new(s)
    }
}

impl From<String> for Shown {
    fn from(s: String) -> Shown {
        Shown::new(&s)
    }
}

impl From<Shown> for String {
    fn from(s: Shown) -> String {
        s.0
    }
}

/// `chitin say --queue --as bobby <asker> <text> --ask .. --why .. --effect .. --undo yes|partly --undo-how ..`
/// The queuer's identity is CHITIN_TITLE, set by the caller (see `queue_env`).
/// `mode` is what the signature will cover: Bobby reads "Run:" or "Dry run:" and the signed text says the same.
pub fn queue_argv(job: &Job, mode: Mode) -> Vec<String> {
    let (can, how) = undo(job);
    let ask = format!("{}: {}", if mode == Mode::Dry { "Dry run" } else { "Run" }, Shown::new(&job.title));
    say_queue(Shown::line(&ask, 200), Shown::line(&job.why, 400), Shown::line(&effect(job), 400), can, Shown::line(&how, 400), &job.asker, intent_text_for(job, mode))
}

/// The same request for a batch: one intent, one signature, every safe job in it. The ask, why, effect and undo
/// name each job; the text lists each with its digest, and what was left out (`approval::batch_text`).
pub fn queue_batch_argv(b: &Batch) -> Vec<String> {
    // Each part is escaped where it is formatted, so a newline or a bidi control in one job's words cannot reach
    // across "; " into the next job's.
    fn each(b: &Batch, max: usize, f: impl Fn(&Job) -> String) -> Shown {
        Shown::line(&b.jobs.iter().map(f).collect::<Vec<_>>().join("; "), max)
    }
    let t = |j: &Job| Shown::new(&j.title);
    let ask = Shown::line(&format!("Run {} jobs: {}", b.jobs.len(), each(b, usize::MAX, |j| t(j).into_string())), 200);
    // "yes" only when every job in it has an undo script; one with manual undo text makes the whole batch "partly".
    let can = if b.jobs.iter().all(|j| undo(j).0 == "yes") { "yes" } else { "partly" };
    let why = each(b, 400, |j| format!("{}: {}", t(j), Shown::new(&j.why)));
    let eff = each(b, 400, |j| format!("{}: {}", t(j), Shown::new(&effect(j))));
    let how = each(b, 400, |j| format!("{}: {}", t(j), Shown::new(&undo(j).1)));
    say_queue(ask, why, eff, can, how, &b.asker, batch_text(b))
}

fn effect(job: &Job) -> String {
    format!("{} (runs at boundary {})", job.manifest.effect, job.manifest.boundary.as_str())
}

/// chitin's signing request takes undo as `yes|no|partly` (`--undo`) and how (`--undo-how`); it refuses free text in
/// `--undo`. Praxis can itself undo only what an undo script does, so a job with one is "yes"; a job with manual undo
/// text only is "partly", and the text says how. The request never claims more than Praxis can do. (A job declares one
/// or the other: `Manifest::validate`.)
fn undo(job: &Job) -> (&'static str, String) {
    let text = job.manifest.undo.clone().filter(|u| !u.trim().is_empty());
    if job.manifest.undo_script_sha256.is_some() {
        ("yes", text.unwrap_or_else(|| "run the undo script in the review".into()))
    } else {
        ("partly", text.unwrap_or_else(|| "no undo was declared".into()))
    }
}

/// The words Bobby reads on the signing request are `Shown`, so no caller can put a raw title, why, effect or undo
/// there. `undo_can` is one of praxis's own words (yes|partly); `to` is the asker, a seat name `Job::validate` checked;
/// `text` is the signed text, whose outside parts `approval::intent_text_with`/`batch_text_with` escape line by line.
fn say_queue(ask: Shown, why: Shown, effect: Shown, undo_can: &'static str, undo_how: Shown, to: &str, text: String) -> Vec<String> {
    let mut a: Vec<String> = ["say", "--queue", "--as", "bobby"].iter().map(|s| s.to_string()).collect();
    a.extend(["--ask".into(), ask.into_string()]);
    a.extend(["--why".into(), why.into_string()]);
    a.extend(["--effect".into(), effect.into_string()]);
    a.extend(["--undo".into(), undo_can.to_string()]);
    a.extend(["--undo-how".into(), undo_how.into_string()]);
    a.push(to.to_string());
    a.push(text);
    a
}

pub fn queue_env(job: &Job) -> Vec<(String, String)> {
    asker_env(&job.asker)
}

fn asker_env(asker: &str) -> Vec<(String, String)> {
    vec![("CHITIN_TITLE".into(), asker.to_string())]
}

/// The report back to the asker, built from fields. It says only what happened: how the run ended and its exit,
/// never the job's title as a thing now true ("done: stop the runner" read as "the runner is stopped" when only
/// the script had exited 0). The title is quoted as the job's name for what it meant to do.
pub fn report_text(job: &Job, run: &Run) -> String {
    use crate::model::RunState;
    let ended = match (run.end_state(), run.succeeded()) {
        (RunState::Done, true) => "ran, exit 0 (the script's own word; praxis checked the exit, not the effect)".to_string(),
        (RunState::Done, false) if run.spawn_error.is_some() => "did not start".to_string(),
        (RunState::Done, false) => format!("failed, exit {}", run.exit.map_or("none".to_string(), |c| c.to_string())),
        (s, _) => s.as_str().to_string(),
    };
    // The run's summary and the job's title are outside words, never claims the report makes: each is quoted, with its own
    // quotes made plain, and labelled as not checked. A summary is the run's own (a synced run's comes from another node),
    // so a sentence in it ("all machines stopped.") reads as what the run said, not as what happened.
    // Hidden characters are escaped first (`quoted`), so a bidi override or isolate cannot carry a closing quote elsewhere,
    // and each is cut inside its own quotes with its own budget (the one cutter keeps or drops each escape whole), so
    // the quotes always balance: a long summary cannot use up the title's budget before its opening quote.
    // The title goes last, so a long one is what is cut, never how the run ended.
    fn quoted(s: &str, max: usize) -> String {
        Shown::line(&Shown::new(s).into_string().replace('"', "'"), max.max(1)).into_string()
    }
    const SUMMARY_MAX: usize = 160;
    let head = format!("{ended}: run {} [job {}]; the run's own summary (not checked): \"{}\"; the job meant to (not checked): \"", Shown::line(&run.id, 80), job.id, quoted(&run.summary, SUMMARY_MAX));
    let used = head.chars().count() + 1; // the title's closing quote
    format!("{head}{}\"", quoted(&job.title, REPORT_MAX.saturating_sub(used)))
}

/// The seat praxis reports runs from: its own, `praxis` (Bobby signed it 2026-12-11, chitin 2ae4ff7141b2; home declares it on
/// phobos with exactly personal-desktop as its edge). A report is never sent as bobby: a bot does not speak as him. None would
/// keep the result in the journal only.
pub const REPORT_SEAT: Option<&str> = Some("praxis");

/// `chitin say --as <seat> <asker> <text>`
pub fn report_argv(seat: &str, job: &Job, run: &Run) -> Vec<String> {
    vec!["say".into(), "--as".into(), seat.into(), job.asker.clone(), report_text(job, run)]
}

/// Finds a tool by searching praxis's own fixed dirs, never the caller's PATH.
pub fn resolve_tool(name: &str, home: &str) -> Option<PathBuf> {
    if let Ok(v) = std::env::var(format!("PRAXIS_{}", name.to_uppercase().replace('-', "_"))) {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Some(p);
        }
    }
    tool_dirs(home).into_iter().map(|d| PathBuf::from(d).join(name)).find(|p| p.is_file())
}

/// The whole environment chitin is started with: the base vars by name from the caller, praxis's fixed PATH, then the pairs
/// the call gives. Nothing else is inherited, so chitin gets the same environment whoever started praxis.
fn chitin_env(home: &str, caller: impl Fn(&str) -> Option<String>, env: &[(String, String)]) -> Vec<(String, String)> {
    let mut e: Vec<(String, String)> = BASE_VARS.iter().filter_map(|k| caller(k).map(|v| (k.to_string(), v))).collect();
    e.push(("PATH".into(), session_path(home)));
    e.extend(env.iter().cloned());
    e
}

fn run_chitin(home: &str, argv: &[String], env: &[(String, String)]) -> Result<String> {
    let bin = resolve_tool("chitin", home).ok_or_else(|| anyhow!("chitin not found in {}; set PRAXIS_CHITIN", Shown::new(&format!("{:?}", tool_dirs(home)))))?;
    let env = chitin_env(home, |k| std::env::var(k).ok(), env);
    let out = Command::new(&bin).args(argv).env_clear().envs(env).stdin(Stdio::null()).output().map_err(|e| anyhow!("could not start {}: {}", Shown::new(&bin.display().to_string()), Shown::new(&e.to_string())))?;
    let (so, se) = (String::from_utf8_lossy(&out.stdout).trim().to_string(), String::from_utf8_lossy(&out.stderr).trim().to_string());
    if !out.status.success() {
        // chitin's own output is outside text: escaped before it reaches the error.
        let said = Shown::new(if se.is_empty() { if so.is_empty() { "no output" } else { &so } } else { &se });
        bail!("chitin {} failed ({}): {said}", argv.first().map_or("", String::as_str), out.status);
    }
    Ok(so)
}

/// One half of a node sync pass as a say to the node's runner seat: the text is exactly what `praxis node-serve` reads, and the
/// meta names the half, the node and the sha256 of the text, so the runner can refuse a text that changed on the way.
/// `chitin say --as <seat> --meta op=<half> --meta node=<node> --meta digest=sha256:<hex> <runner> <text>`
pub fn node_say_argv(seat: &str, runner: &str, node: &str, half: &str, body: &[u8]) -> Result<Vec<String>> {
    let text = std::str::from_utf8(body).map_err(|_| anyhow!("the {} request for {} is not text; chitin carries text only", Shown::new(half), Shown::new(node)))?;
    let meta = [format!("op={half}"), format!("node={node}"), format!("digest=sha256:{}", crate::digest::sha256_hex(body))];
    let mut v: Vec<String> = vec!["say".into(), "--as".into(), seat.into()];
    for m in meta {
        v.push("--meta".into());
        v.push(m);
    }
    v.push(runner.into());
    v.push(text.into());
    Ok(v)
}

/// The blob a runner named when it acked a say done, from the state lines of `chitin msg <id> --json`. A declined say is an
/// error carrying the runner's reason; a say not yet done is an error too, so nothing is ever taken from half an answer.
pub fn done_ref(states: &str) -> Result<String> {
    let mut found = None;
    for line in states.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| anyhow!("unreadable state line from chitin: {}", Shown::new(&e.to_string())))?;
        match v["state"].as_str() {
            Some("declined") => bail!("the runner declined: {}", Shown::new(v["why"].as_str().unwrap_or("no reason given"))),
            Some("done") => found = Some(v["ref"].as_str().or(v["artifact"].as_str()).map(str::to_string)),
            _ => {}
        }
    }
    match found {
        Some(Some(r)) => Ok(r),
        Some(None) => bail!("the runner acked done without naming a blob"),
        None => bail!("the runner has not acked done yet"),
    }
}

pub fn say_node(home: &str, seat: &str, runner: &str, node: &str, half: &str, body: &[u8]) -> Result<String> {
    run_chitin(home, &node_say_argv(seat, runner, node, half, body)?, &[])
}

/// What `node-serve` wrote for the say `msg_id`: the blob its runner's done ack names.
pub fn node_answer(home: &str, msg_id: &str) -> Result<Vec<u8>> {
    let r = done_ref(&run_chitin(home, &["msg".into(), msg_id.into(), "--json".into()], &[])?)?;
    Ok(run_chitin(home, &["blob".into(), "show".into(), r], &[])?.into_bytes())
}

/// Queue the job's sign for Bobby; Ok is the waiting intent's id, and only that (`queued_intent`).
pub fn queue_intent(home: &str, job: &Job, mode: Mode) -> Result<String> {
    queued_intent(&run_chitin(home, &queue_argv(job, mode), &queue_env(job))?)
}

pub fn queue_batch_intent(home: &str, b: &Batch) -> Result<String> {
    queued_intent(&run_chitin(home, &queue_batch_argv(b), &asker_env(&b.asker))?)
}

/// The id of the intent chitin queued for Bobby's signature, from `chitin say --queue`'s output
/// (`queued <12 hex>: waits for bobby's signature ...`). Anything else is an error, never a success: chitin also prints
/// `queued <msg_id>` when it spools a plain say, and a plain say is not a sign request.
pub fn queued_intent(out: &str) -> Result<String> {
    out.lines()
        .find_map(|l| {
            let (id, rest) = l.strip_prefix("queued ")?.split_once(": ")?;
            let hex = id.len() == 12 && id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            (hex && rest.starts_with("waits for bobby's signature")).then(|| id.to_string())
        })
        .ok_or_else(|| anyhow!("chitin queued no waiting intent for bobby (it said: {})", if out.is_empty() { "nothing" } else { out }))
}

/// The seat that asks: the flag, else CHITIN_TITLE. There is no default: "bobby" signs through an
/// external signer and never asks, so an unnamed asker refuses before anything is written.
pub fn resolve_seat(flag: Option<String>, env_title: Option<String>, flag_name: &str) -> Result<String> {
    let named = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    let seat = named(flag).or_else(|| named(env_title)).ok_or_else(|| anyhow!("no asking seat: pass {flag_name} SEAT or set CHITIN_TITLE to the seat that asks (praxis never falls back to bobby, who signs)"))?;
    acting_seat(&seat, flag_name)
}

/// Every name a caller supplies for who asks or acts (--asker, --by, --as, CHITIN_TITLE, a script's `# from:`) passes
/// here. "bobby", in any letter case, never does: that name signs, by passkey, and nothing a seat types can stand for
/// it. The rest is held to the asker's rule (`model::seat_char`), so no hidden character makes a look-alike and no
/// seat name reads as `user:<login>`.
pub fn acting_seat(name: &str, what: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() {
        bail!("{what} is empty: name the seat that asks or acts");
    }
    if n.eq_ignore_ascii_case(crate::approval::APPROVER) {
        bail!("refused: {what} {n}: bobby is the signer, never a seat that asks or acts; name the seat that does (its CHITIN_TITLE)");
    }
    if !n.chars().all(crate::model::seat_char) {
        bail!("refused: {what} {}: a seat name has only letters, digits, - and _", Shown::line(n, 80));
    }
    Ok(n.to_string())
}

pub fn report(home: &str, job: &Job, run: &Run) -> Result<String> {
    let seat = REPORT_SEAT.ok_or_else(|| anyhow!("praxis has no chitin seat of its own yet and never reports as bobby; the result is in the journal (praxis show {})", job.id))?;
    run_chitin(home, &report_argv(seat, job, run), &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::tests::job;

    /// The sign link in the text Bobby signs is escaped like a report (Codex re-check of 95607c8, approval.rs:183): a
    /// char that is Cf (U+202E, U+2067, U+00AD) or Zl (U+2028) shows as `\u{XXXX}`, so it cannot reorder or break the line.
    #[test]
    fn the_sign_link_in_the_signed_text_is_escaped_by_category() {
        let j = job("0123456789ab", "t", None, false);
        let t = crate::approval::intent_text_with(&j, crate::model::Mode::Apply, Some("https://h/a\u{202E}b\u{2067}c\u{00AD}d\u{2028}e"));
        let line = t.lines().find(|l| l.starts_with("praxis-sign: ")).expect("a sign line");
        assert_eq!(line, "praxis-sign: https://h/a\\u{202E}b\\u{2067}c\\u{00AD}d\\u{2028}e", "{t}");
        assert!(!t.chars().any(|c| c == '\u{202E}' || c == '\u{2067}' || c == '\u{00AD}' || c == '\u{2028}'), "{t:?}");
    }

    /// Every other line of signed text that carries outside words is escaped the same way: a job's title, and a batch's
    /// titles and sign link (each was filtered by `is_control` only, so a Cf char such as U+202E passed through).
    #[test]
    fn titles_and_the_batch_sign_link_in_signed_text_are_escaped_by_category() {
        // The signed text is lines by design, so its own newlines are not hidden chars; the title's newline is pinned
        // escaped (`\u{000A}`) by the ends_with check below.
        let raw = |t: &str| t.chars().any(|c| c == '\u{202E}' || c == '\u{2067}' || c == '\u{00AD}' || c == '\u{2028}');
        let mut j = job("0123456789ab", "t", None, false);
        j.title = "a\u{202E}b\u{2067}c\u{00AD}d\u{2028}e\nf".into();
        let t = crate::approval::intent_text_with(&j, crate::model::Mode::Apply, None);
        assert!(t.ends_with("\npraxis: a\\u{202E}b\\u{2067}c\\u{00AD}d\\u{2028}e\\u{000A}f"), "{t}");
        assert!(!raw(&t), "{t:?}");
        let sandboxed = |id: &str| {
            let mut j = job(id, "t", None, false);
            j.manifest.boundary = crate::model::Boundary::Sandbox;
            j.title = "x\u{202E}y".into();
            j
        };
        let b = crate::approval::Batch::of(&[sandboxed("0123456789ab"), sandboxed("ba9876543210")]).unwrap();
        let t = crate::approval::batch_text_with(&b, Some("https://h/a\u{202E}b\u{2067}c\u{00AD}d\u{2028}e"));
        assert!(t.lines().any(|l| l == "praxis-sign: https://h/a\\u{202E}b\\u{2067}c\\u{00AD}d\\u{2028}e"), "{t}");
        assert!(t.contains("x\\u{202E}y; x\\u{202E}y"), "{t}");
        assert!(!t.chars().any(|c| c == '\u{202E}' || c == '\u{2067}' || c == '\u{00AD}' || c == '\u{2028}'), "{t:?}");
    }

    /// A start ticket that cannot be recorded says so; it is never reported as "already has a start ticket"
    /// (Codex re-check of 95607c8, approval.rs:859-862). A run id the record refuses as a key makes the write fail.
    #[test]
    fn a_ticket_that_cannot_be_recorded_names_the_cause_not_a_replay() {
        let d = tempfile::tempdir().unwrap();
        let journal = crate::journal::Journal::open(d.path()).unwrap();
        let j = job("0123456789ab", "t", None, false);
        let i = crate::approval::Intent { id: "aabbccddeeff".into(), text: crate::approval::intent_text(&j), signed_at: 0, signer: "bobby".into(), verifier: "webauthn".into(), closed: false };
        let starter = crate::model::Starter { uid: crate::approval::own_uid(), terminal: Some("/dev/ttys009".into()), serve: None };
        let e = crate::approval::issue_start_ticket(&j, &Default::default(), "not/a key", &i, &journal, &starter).unwrap_err().to_string();
        assert!(e.contains("could not be recorded") && !e.contains("already has"), "{e}");
        let ok = crate::approval::issue_start_ticket(&j, &Default::default(), "a1b2c3d4e5f6", &i, &journal, &starter);
        assert!(ok.is_ok(), "{ok:?}");
        let again = crate::approval::issue_start_ticket(&j, &Default::default(), "a1b2c3d4e5f6", &i, &journal, &starter).unwrap_err().to_string();
        assert!(again.contains("already has a start ticket"), "{again}");
    }
    use crate::model::Boundary;

    const NASTY: &[&str] = &["plain", "(parenthetical) here", "it's \"quoted\"", "a; b && c | d", "$(whoami) `id` $HOME", "line1\nline2\r\n# from: evil", "emoji 🦉 and ünïcode", "<tag> & {brace} [x] *?", "--flag-looking", "-", ""];

    fn run(ok: bool) -> Run {
        Run { id: "r".into(), job: "0123456789ab".into(), name: String::new(), started_at: "a".into(), ended_at: "b".into(), exit: Some(if ok { 0 } else { 2 }), signal: None, spawn_error: None, boundary_used: Boundary::None, env_digest: "e".into(), output_digest: "o".into(), output_bytes: 0, approval: None, summary: "exit 0; 3 lines of output".into(), dry: false, started_by: None }
    }

    #[test]
    fn chitin_gets_only_the_base_vars_the_fixed_path_and_the_given_pairs() {
        let caller = |k: &str| match k {
            "HOME" => Some("/h".to_string()),
            "CHITIN_TITLE" | "CHITIN_OTHER" => Some("from-the-caller".to_string()),
            "PATH" => Some("/caller/bin".to_string()),
            _ => None,
        };
        let e = chitin_env("/h", caller, &asker_env("seat-a"));
        let names: Vec<&str> = e.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["HOME", "PATH", "CHITIN_TITLE"], "{e:?}");
        assert_eq!(e[1].1, session_path("/h"), "PATH is praxis's own, never the caller's");
        assert_eq!(e[2].1, "seat-a", "the title the call gives reaches chitin, not the caller's");
    }

    #[test]
    fn only_a_waiting_intent_for_bobby_counts_as_queued() {
        let ok = "queued 0123456789ab: waits for bobby's signature (Touch ID); see: chitin pending --as bobby";
        assert_eq!(queued_intent(ok).unwrap(), "0123456789ab");
        for bad in ["queued 0123456789ab", "queued msg-abc: spooled", "written 0123456789ab", "queued 0123456789AB: waits for bobby's signature", "queued 0123456789ab: waits for seat-a's signature", ""] {
            assert!(queued_intent(bad).is_err(), "{bad:?} is not a waiting intent");
        }
    }

    #[test]
    fn an_asker_is_named_or_refused_never_bobby_by_default() {
        assert_eq!(resolve_seat(Some("seat-a".into()), Some("seat-b".into()), "--asker").unwrap(), "seat-a");
        assert_eq!(resolve_seat(None, Some("seat-b".into()), "--asker").unwrap(), "seat-b");
        for env in [None, Some(String::new()), Some("  ".into())] {
            let e = resolve_seat(None, env, "--asker").unwrap_err().to_string();
            assert!(e.contains("--asker SEAT") && e.contains("never falls back to bobby"), "{e}");
        }
    }

    #[test]
    fn a_seat_that_acts_is_never_bobby_in_any_case_nor_a_look_alike() {
        for ok in ["seat-a", "seat_b", "Seat3", "bobby-helper", " seat-a "] {
            assert_eq!(acting_seat(ok, "--as").unwrap(), ok.trim());
        }
        for signer in ["bobby", "Bobby", "BOBBY", " bObby "] {
            let e = acting_seat(signer, "--as").unwrap_err().to_string();
            assert!(e.contains("bobby is the signer"), "{signer:?}: {e}");
        }
        for bad in ["bobby\u{200b}", "\u{200b}bobby", "user:bobby", "user:u", "seat a", "b\u{43e}bby"] {
            let e = acting_seat(bad, "--as").unwrap_err().to_string();
            assert!(e.contains("only letters, digits, - and _") && !e.contains('\u{200b}'), "{bad:?}: {e}");
        }
    }

    #[test]
    fn a_report_is_never_sent_as_bobby() {
        // With no seat of its own, report() refuses before it looks for chitin at all: nothing is run, nothing is sent as bobby.
        assert!(REPORT_SEAT.map_or(true, |s| s != "bobby"), "the report seat is never bobby");
        if let Some(seat) = REPORT_SEAT {
            let argv = report_argv(seat, &job("0123456789ab", "t", None, false), &run(true));
            assert_eq!(&argv[..4], ["say", "--as", "praxis", "seat-a"], "a report goes out as praxis's own seat, to the asker");
        }
        if REPORT_SEAT.is_none() {
            let j = job("0123456789ab", "t", None, false);
            let e = report("/nonexistent-praxis-home", &j, &run(true)).unwrap_err().to_string();
            assert!(e.contains("never reports as bobby") && e.contains("praxis show 0123456789ab"), "{e}");
        }
    }

    #[test]
    fn titles_with_punctuation_are_data_in_a_single_argv_element_each() {
        for t in NASTY {
            let mut j = job("0123456789ab", "t", None, false);
            j.title = if t.is_empty() { "x".into() } else { t.to_string() };
            let argv = report_argv("praxis", &j, &run(true));
            assert_eq!(argv.len(), 5, "{t:?}");
            assert_eq!(&argv[..4], ["say", "--as", "praxis", "seat-a"]);
            assert!(argv[4].starts_with("ran, exit 0 (the script's own word; praxis checked the exit, not the effect): "), "{t:?} -> {:?}", argv[4]);
            assert!(!argv[4].contains('\n') && !argv[4].contains('\r'), "one line: {t:?}");
            assert!(argv[4].contains("[job 0123456789ab]") && argv[4].contains("exit 0; 3 lines of output"), "the parts after the title survive: {:?}", argv[4]);
            let q = queue_argv(&j, Mode::Apply);
            assert_eq!(q[..4], ["say", "--queue", "--as", "bobby"]);
            assert_eq!(q[q.len() - 2], "seat-a", "positional recipient is the asker, last two args are recipient + text");
            assert!(q[q.len() - 1].contains("praxis-digest: sha256:"));
        }
    }

    #[test]
    fn a_parenthetical_survives_in_the_report() {
        let mut j = job("0123456789ab", "t", None, false);
        j.title = "exe-host 2/3: paste the Client ID (not a secret)".into();
        assert!(report_text(&j, &run(true)).contains("(not a secret)"));
    }

    #[test]
    fn failures_say_failed_and_long_titles_are_cut_not_dropped() {
        let mut j = job("0123456789ab", "t", None, false);
        j.title = "t".repeat(5000);
        let r = report_text(&j, &run(false));
        assert!(r.starts_with("failed, exit 2: ") && r.chars().count() <= REPORT_MAX, "{r}");
        assert!(r.contains("[job 0123456789ab]; the run's own summary (not checked): \"exit 0; 3 lines of output\"; the job meant to (not checked): \"ttt") && r.ends_with('"'), "a long title is cut, never how the run ended, and its quote is closed: {r}");
    }

    #[test]
    fn a_report_says_only_what_happened_never_the_title_as_done() {
        let mut j = job("0123456789ab", "t", None, false);
        j.title = "stop the machines-pr runner".into();
        let ok = report_text(&j, &run(true));
        assert!(!ok.starts_with("done") && !ok.contains("done:"), "exit 0 is not the effect: {ok}");
        assert!(ok.starts_with("ran, exit 0") && ok.contains("not the effect") && ok.ends_with("the job meant to (not checked): \"stop the machines-pr runner\""), "{ok}");
        // Codex on e512fcb (chitin.rs:90): a title with a second sentence stays inside the quote, never a claim.
        j.title = "stop the runner. Runner stopped and \"removed\"".into();
        let two = report_text(&j, &run(true));
        assert!(two.ends_with("the job meant to (not checked): \"stop the runner. Runner stopped and 'removed'\""), "{two}");
        assert_eq!(two.matches('"').count(), 4, "two quoted spans, the summary's and the title's: {two}");
        // Codex on 1b7c899 (chitin.rs:92): a hidden character cannot move the closing quote. Escaped by category, so a
        // character no list named is escaped too: U+202E (RLO), U+2067 (RLI), U+00AD (soft hyphen), U+E0041 (a tag),
        // U+2028 (line separator) and U+0007 (bell).
        j.title = "a\u{202E}b\u{2067}c\u{00AD}d\u{E0041}e\u{2028}f\u{0007}g".into();
        let hid = report_text(&j, &run(true));
        assert!(hid.ends_with("\"a\\u{202E}b\\u{2067}c\\u{00AD}d\\u{E0041}e\\u{2028}f\\u{0007}g\""), "{hid}");
        assert!(!hid.chars().any(hidden), "no hidden character reaches the report: {hid:?}");
        // The run's own words too: they come before the quote and could reorder it.
        let mut odd = run(true);
        odd.summary = "ok\u{202E}".into();
        assert!(report_text(&j, &odd).contains("ok\\u{202E}"));
        let mut killed = run(false);
        killed.exit = None;
        killed.signal = Some(9);
        killed.summary = "timed out after 300s".into();
        assert!(report_text(&j, &killed).starts_with("killed: run r [job 0123456789ab]; the run's own summary (not checked): \"timed out after 300s\";"), "{}", report_text(&j, &killed));
        let mut stopped = run(true);
        stopped.summary = "interrupted: praxis got SIGTERM".into();
        assert!(report_text(&j, &stopped).starts_with("stopped: "), "exit 0 after an interrupt is not a clean run: {}", report_text(&j, &stopped));
        let mut unstarted = run(false);
        unstarted.exit = None;
        unstarted.spawn_error = Some("no such file".into());
        assert!(report_text(&j, &unstarted).starts_with("did not start: "));
    }

    #[test]
    fn queue_carries_effect_and_undo_and_runs_as_the_asker() {
        let j = job("0123456789ab", "t", None, false);
        let q = queue_argv(&j, Mode::Apply);
        let at = |flag: &str| q[q.iter().position(|a| a == flag).unwrap() + 1].clone();
        assert_eq!(at("--ask"), "Run: job 0123456789ab");
        assert!(q.last().unwrap().contains("praxis-mode: apply"));
        let d = queue_argv(&j, Mode::Dry);
        assert_eq!(d[d.iter().position(|a| a == "--ask").unwrap() + 1], "Dry run: job 0123456789ab");
        assert!(d.last().unwrap().contains("praxis-mode: dry"));
        assert!(at("--effect").starts_with("e (runs at boundary none)"));
        assert_eq!(at("--undo"), "partly", "manual undo text only: Praxis cannot undo it itself");
        assert_eq!(at("--undo-how"), "u");
        assert_eq!(queue_env(&j), vec![("CHITIN_TITLE".to_string(), "seat-a".to_string())]);
    }

    #[test]
    fn undo_is_what_chitin_takes_yes_only_with_an_undo_script() {
        // chitin refuses anything but yes|no|partly in --undo ("a signing request needs undo (yes|no|partly)").
        let mut j = job("0123456789ab", "t", None, false);
        j.manifest.undo_script_sha256 = Some("ab".repeat(32));
        let q = queue_argv(&j, Mode::Apply);
        let at = |flag: &str| q[q.iter().position(|a| a == flag).unwrap() + 1].clone();
        assert_eq!((at("--undo").as_str(), at("--undo-how").as_str()), ("yes", "u"));
        j.manifest.undo = None;
        let q = queue_argv(&j, Mode::Apply);
        assert_eq!(q[q.iter().position(|a| a == "--undo-how").unwrap() + 1], "run the undo script in the review");
        for q in [queue_argv(&j, Mode::Dry), queue_argv(&job("0123456789ab", "t", None, false), Mode::Apply)] {
            let can = &q[q.iter().position(|a| a == "--undo").unwrap() + 1];
            assert!(["yes", "no", "partly"].contains(&can.as_str()), "{can}");
        }
    }

    #[test]
    fn a_batch_is_one_request_from_its_asker_naming_each_job() {
        // Only jobs the sandbox bounds are batched (widening::widenings).
        let sandboxed = |id: &str| {
            let mut j = job(id, "t", None, false);
            j.manifest.boundary = Boundary::Sandbox;
            j
        };
        let batch = Batch::of(&[sandboxed("0123456789ab"), sandboxed("ba9876543210")]).unwrap();
        let q = queue_batch_argv(&batch);
        let at = |flag: &str| q[q.iter().position(|a| a == flag).unwrap() + 1].clone();
        assert_eq!(q[..4], ["say", "--queue", "--as", "bobby"]);
        assert_eq!(at("--ask"), "Run 2 jobs: job 0123456789ab; job ba9876543210");
        assert!(at("--effect").starts_with("job 0123456789ab: e (runs at boundary sandbox); job ba9876543210: e"));
        assert_eq!(at("--undo"), "partly", "no job in it has an undo script");
        assert_eq!(at("--undo-how"), "job 0123456789ab: u; job ba9876543210: u");
        assert_eq!((q[q.len() - 2].as_str(), q[q.len() - 1].clone()), ("seat-a", batch_text(&batch)));
        assert_eq!(asker_env(&batch.asker), vec![("CHITIN_TITLE".to_string(), "seat-a".to_string())]);
    }

    /// A sign's line prints the intent id read from chitin's job file, which nothing checks as a key: escaped by category.
    #[test]
    fn a_sign_states_line_escapes_the_intent_id_read_from_chitins_job_file() {
        let hostile = "ab\u{202E}c\u{2028}d\ne";
        let used = crate::approval::SignState::Used { intent: hostile.into(), signed_at: 0, seen: crate::approval::Seen { started: Some((format!("run {hostile} started on it"), "t\u{202E}".into())), taken_at: None, dry_runs: 0 } };
        let dnh = crate::approval::SignState::DoesNotHold { intent: hostile.into(), signed_at: 0, why: "w\u{2067}".into() };
        for l in [used.line("0123456789ab"), dnh.line("0123456789ab")] {
            assert!(l.contains("ab\\u{202E}c\\u{2028}d\\u{000A}e"), "{l}");
            assert!(!l.chars().any(|c| c == '\u{202E}' || c == '\u{2028}' || c == '\u{2067}' || c == '\n'), "{l:?}");
        }
    }

    /// Codex on ec70c17 (chitin.rs:98-104): the signing request's --ask/--why/--effect/--undo-how went through `flat`,
    /// which replaced Cc only, so a Cf char (U+202E, U+2067, U+00AD) or U+2028/2029 reached Bobby's prompt. They are
    /// `Shown` now; checked through the real argv builders, one job and a batch, on every argv element.
    #[test]
    fn hostile_words_never_reach_the_signing_request_argv_raw() {
        const BAD: [char; 6] = ['\u{202E}', '\u{2067}', '\u{00AD}', '\u{2028}', '\u{2029}', '\n'];
        let hostile = |w: &str| format!("{w}\u{202E}a\u{2067}b\u{00AD}c\u{2028}d\u{2029}e\nf");
        let plain = |w: &str| format!("{w} plain");
        let mk = |id: &str, f: &dyn Fn(&str) -> String| {
            let mut j = job(id, "t", None, false);
            j.manifest.boundary = Boundary::Sandbox;
            j.title = f("title");
            j.why = f("why");
            j.manifest.effect = f("effect");
            j.manifest.undo = Some(f("undo"));
            j
        };
        let one = queue_argv(&mk("0123456789ab", &hostile), Mode::Apply);
        let b = Batch::of(&[mk("0123456789ab", &hostile), mk("ba9876543210", &hostile)]).unwrap();
        let many = queue_batch_argv(&b);
        // The same requests from plain words: the line structure the text has by design.
        let one_plain = queue_argv(&mk("0123456789ab", &plain), Mode::Apply);
        let many_plain = queue_batch_argv(&Batch::of(&[mk("0123456789ab", &plain), mk("ba9876543210", &plain)]).unwrap());
        for (q, p) in [(&one, &one_plain), (&many, &many_plain)] {
            // The last element is the text Bobby signs, which is lines by design (`approval::intent_text_with` and
            // `approval::batch_text_with` join their `praxis-*` key lines with '\n'): those newlines are structure.
            // A field's own newline never adds one: the hostile text has exactly the plain text's lines, no line of it
            // carries a raw hidden char, and the title's newline arrives escaped. Every other element is one line.
            let (text, flags) = q.split_last().unwrap();
            assert_eq!(text.lines().count(), p.last().unwrap().lines().count(), "a field added a line: {text:?}");
            assert_eq!(flags.len(), p.len() - 1);
            for a in flags {
                assert!(!a.chars().any(|c| BAD.contains(&c)), "a raw hidden char reached argv: {a:?}");
            }
            assert!(!text.chars().any(|c| c != '\n' && BAD.contains(&c)), "a raw hidden char reached the signed text: {text:?}");
            assert!(text.contains("title\\u{202E}a\\u{2067}b\\u{00AD}c\\u{2028}d\\u{2029}e\\u{000A}f"), "{text:?}");
            let at = |flag: &str| q[q.iter().position(|a| a == flag).unwrap() + 1].clone();
            for (flag, word) in [("--ask", "title"), ("--why", "why"), ("--effect", "effect"), ("--undo-how", "undo")] {
                let v = at(flag);
                assert!(v.contains(&format!("{word}\\u{{202E}}a\\u{{2067}}b\\u{{00AD}}c\\u{{2028}}d\\u{{2029}}e\\u{{000A}}f")), "{flag}: {v}");
            }
        }
        assert!(one[one.iter().position(|a| a == "--ask").unwrap() + 1].starts_with("Run: title\\u{202E}"));
    }

    #[test]
    fn shown_escapes_by_category_and_keeps_only_newlines_when_asked() {
        assert_eq!(Shown::new("a\u{202E}b\tc\nd").as_str(), "a\\u{202E}b\\u{0009}c\\u{000A}d");
        assert_eq!(Shown::join_lines(&[Shown::new("a\u{202E}b"), Shown::new("c\r")]).as_str(), "a\\u{202E}b\nc\\u{000D}");
        assert_eq!(Shown::join_lines(&[Shown::new("x\ny")]).as_str(), "x\\u{000A}y", "a line's own newline stays escaped");
        assert_eq!(Shown::join_lines(&[]).as_str(), "");
        assert_eq!(Shown::new(Shown::new("x\u{2029}").as_str()), Shown::new("x\u{2029}"), "escaping twice reads the same");
        assert_eq!(Shown::line("a  b\u{2028}c", 4).as_str(), "a b…");
        assert_eq!(Shown::line("a \u{3000} b\nc", 20).as_str(), "a b\\u{000A}c", "visible spaces join; a newline is escaped");
    }

    /// A cut never falls inside an escape (Consolidator's re-check of a8c0918, approval.rs:201): with the 120th
    /// character inside a `\u{202E}`, the escape is dropped whole and the line still ends in a visible mark.
    #[test]
    fn a_cut_keeps_or_drops_each_escape_whole() {
        let s = format!("{}\u{202E}tail", "x".repeat(116));
        let t = Shown::cut(&s, 120).into_string();
        assert_eq!(t, format!("{}…", "x".repeat(116)), "{t:?}");
        let l = Shown::line(&s, 120).into_string();
        assert_eq!(l, t, "{l:?}");
        assert_eq!(Shown::cut("ab\u{202E}", 20).as_str(), "ab\\u{202E}", "no cut when it fits");
        let ok = format!("{}\u{202E}", "x".repeat(111));
        assert_eq!(Shown::cut(&ok, 120).as_str(), format!("{}\\u{{202E}}", "x".repeat(111)), "an escape that fits is whole");
        // the same title in the text Bobby signs (`approval::one_line`, approval.rs:201)
        let mut j = job("0123456789ab", "t", None, false);
        j.title = s.clone();
        let signed = crate::approval::intent_text_with(&j, crate::model::Mode::Apply, None);
        assert!(signed.ends_with(&format!("\npraxis: {}…", "x".repeat(116))), "{signed:?}");
    }

    /// Codex on 66c9557 (chitin.rs:186–187, 195–204, 263–265; ops.rs:685–695): the cutter is fed text that already holds
    /// escapes (an `--ask` built around `Shown::new(title)`, a log line read back). Cut at every position, an existing
    /// `\u{X…}` of 4, 5 or 6 hex digits is kept or dropped whole, never split into a fragment such as `\u{20…`.
    #[test]
    fn a_cut_of_pre_escaped_text_keeps_or_drops_each_existing_escape_whole() {
        // The third escape is already text in the input (a log line read back): six digits, kept whole too.
        for raw in ["ab\u{202E}cd\u{E0041}ef\\u{10FFFF}gh", "\u{2028}\u{2029}x", "x\u{FE0F}"] {
            let pre = Shown::new(raw).into_string();
            assert!(pre.contains("\\u{"), "{pre}");
            let total = pre.chars().count();
            for max in 0..=total + 1 {
                for cut in [Shown::cut(&pre, max).into_string(), Shown::line(&pre, max).into_string(), cut_escaped(&pre, max)] {
                    assert!(cut.chars().count() <= max.max(1), "max {max}: {cut:?}");
                    let body = cut.strip_suffix('…').unwrap_or(&cut);
                    // What is kept is a prefix of the escaped text made of whole units: every `\u{` in it closes.
                    assert!(pre.starts_with(body), "max {max}: {cut:?} is not a prefix of {pre:?}");
                    let units = escaped_units(&pre);
                    let mut at = 0;
                    for u in &units {
                        if at == body.len() {
                            break;
                        }
                        at += u.len();
                        assert!(at <= body.len(), "max {max}: a unit {u:?} was split in {cut:?}");
                    }
                    assert_eq!(at, body.len(), "max {max}: {cut:?}");
                }
            }
            // Cutting the escaped text reads the same as cutting the raw text: one escape, one unit.
            for max in 0..=total + 1 {
                assert_eq!(Shown::cut(&pre, max), Shown::cut(raw, max), "max {max}");
            }
        }
        // An escape is a unit only in the form praxis writes: 4 to 6 uppercase hex digits and a closing brace.
        assert_eq!(escaped_units("\\u{202E}").len(), 1);
        assert_eq!(escaped_units("\\u{10FFFF}").len(), 1);
        assert_eq!(escaped_units("\\u{20e}").len(), "\\u{20e}".len(), "lowercase or short: plain characters");
        assert_eq!(escaped_units("\\u{1234567}").len(), "\\u{1234567}".len(), "seven digits: plain characters");
        assert_eq!(escaped_units("\\u{202E").len(), "\\u{202E".len(), "unclosed: plain characters");
        // The signing request's --ask around an escaped title, cut inside the title's escape.
        let mut j = job("0123456789ab", "t", None, false);
        j.title = format!("{}\u{202E}tail", "x".repeat(190));
        let q = queue_argv(&j, Mode::Apply);
        let ask = &q[q.iter().position(|a| a == "--ask").unwrap() + 1];
        assert_eq!(ask, &format!("Run: {}…", "x".repeat(190)), "{ask:?}");
    }

    /// Codex on 66c9557 (chitin.rs:253–266): the run's summary is quoted, labelled as the run's own, and cut inside its
    /// own quotes; a long summary cannot use the title's budget, and the quotes always balance.
    #[test]
    fn a_reports_summary_and_title_are_each_quoted_and_cut_inside_their_own_quotes() {
        let mut j = job("0123456789ab", "t", None, false);
        let mut r = run(true);
        for (summary, title) in [("s".repeat(5000), "t".repeat(5000)), (format!("{}\u{202E}\"x\"", "s".repeat(157)), format!("{}\u{2067}", "t".repeat(400))), (String::new(), String::new())] {
            r.summary = summary.clone();
            j.title = title.clone();
            let t = report_text(&j, &r);
            assert!(t.chars().count() <= REPORT_MAX, "{t}");
            assert_eq!(t.matches('"').count(), 4, "{t}");
            assert!(t.contains("; the run's own summary (not checked): \"") && t.contains("\"; the job meant to (not checked): \"") && t.ends_with('"'), "{t}");
            assert!(!t.chars().any(hidden), "{t:?}");
            let (_, title_part) = t.split_once("; the job meant to (not checked): \"").unwrap();
            if !title.is_empty() {
                assert!(title_part.starts_with('t'), "the title keeps its own budget: {t}");
            }
            for part in [t.split('"').nth(1).unwrap(), title_part.trim_end_matches('"')] {
                let body = part.strip_suffix('…').unwrap_or(part);
                assert!(escaped_units(body).iter().all(|u| !u.starts_with("\\u{") || escape_at(u) == Some(u.len())) && !body.ends_with("\\u{") && !body.contains("\\u{}"), "{part:?}");
            }
        }
    }

    /// Hidden is wider than Cc and Cf (Consolidator's re-check of a8c0918): every Default_Ignorable_Code_Point, such as
    /// the Hangul filler U+3164 and the combining grapheme joiner U+034F, is escaped too.
    #[test]
    fn default_ignorable_chars_are_escaped_too() {
        assert_eq!(Shown::new("a\u{3164}b\u{034F}c\u{115F}d\u{FE0F}e\u{E0100}f\u{FFA0}g").as_str(), "a\\u{3164}b\\u{034F}c\\u{115F}d\\u{FE0F}e\\u{E0100}f\\u{FFA0}g");
        assert_eq!(Shown::new("plain ünïcode 🦉").as_str(), "plain ünïcode 🦉");
        assert_eq!(Shown::from("plain").to_string(), "plain");
    }

    #[test]
    fn tools_are_found_in_fixed_dirs_not_the_callers_path() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join(".local/bin")).unwrap();
        std::fs::write(d.path().join(".local/bin/chitin"), "#!/bin/sh\n").unwrap();
        let home = d.path().to_str().unwrap();
        assert!(resolve_tool("chitin", home).unwrap().ends_with(".local/bin/chitin"));
        assert!(resolve_tool("definitely-not-a-tool", home).is_none());
    }

    #[test]
    fn a_node_say_carries_the_request_as_its_text_and_names_its_digest() {
        let body = b"{\"op\":\"pull\",\"from\":3}\n";
        let v = node_say_argv("praxis", "work-orthrus-runner", "orthrus", "pull", body).unwrap();
        assert_eq!(&v[..3], ["say", "--as", "praxis"]);
        let digest = format!("digest=sha256:{}", crate::digest::sha256_hex(body));
        assert_eq!(v[3..9], ["--meta", "op=pull", "--meta", "node=orthrus", "--meta", digest.as_str()]);
        assert_eq!(v[9], "work-orthrus-runner");
        assert_eq!(v[10].as_bytes(), body, "the text is the request, byte for byte");
        assert_eq!(v.len(), 11);
        assert!(node_say_argv("praxis", "r", "orthrus", "push", &[0xff, 0xfe]).is_err(), "chitin carries text only");
    }

    #[test]
    fn an_answer_is_taken_only_from_a_done_ack_that_names_a_blob() {
        let read = r#"{"ts":"t","state":"read","signer":"work-orthrus-runner"}"#;
        let acting = r#"{"ts":"t","state":"acting","signer":"work-orthrus-runner"}"#;
        let done = r#"{"ts":"t","state":"done","signer":"work-orthrus-runner","ref":"sha256:ab"}"#;
        assert_eq!(done_ref(&format!("{read}\n{acting}\n{done}\n")).unwrap(), "sha256:ab");
        assert_eq!(done_ref(r#"{"state":"done","artifact":"sha256:cd"}"#).unwrap(), "sha256:cd");
        assert!(done_ref(&format!("{read}\n{acting}\n")).unwrap_err().to_string().contains("not acked done"));
        assert!(done_ref("").unwrap_err().to_string().contains("not acked done"));
        assert!(done_ref(r#"{"state":"done"}"#).unwrap_err().to_string().contains("without naming a blob"));
        let declined = r#"{"state":"declined","why":"kind nix-build is not declared here"}"#;
        assert!(done_ref(&format!("{read}\n{declined}\n")).unwrap_err().to_string().contains("kind nix-build is not declared here"));
        assert!(done_ref("not json").is_err());
    }
}
