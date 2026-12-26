//! The two output boundaries. Everything praxis writes to its own stdout or stderr leaves through here, and every
//! JSON text it sends anyone is written by the one writer here.
//!
//! Boundary 1, display text: `line`, `lines` and `block` are the only code in src/ that touches `std::io::stdout()` or
//! `stderr()` (or a print macro). `line` and `lines` take only `Shown`, so outside text reaches a reader only escaped
//! (`chitin::Shown`: every hidden character as a visible `\u{XXXX}`); `block` takes `&'static str`, praxis's own text
//! such as USAGE. `text` and `data` take bytes a child or another program wrote and make each line a `Shown` (or, for a
//! JSON line, re-escape it losslessly, as boundary 2 does). A write that fails (a closed pipe, `praxis runs | head`) is
//! dropped, never a panic: a lost line is the lesser harm than a run that is never recorded.
//!
//! Boundary 2, data: `json` and `json_bytes` are serde_json with one `Formatter` (`Escaping`) that writes every hidden
//! character inside a JSON string as a `\uXXXX` escape (a surrogate pair above U+FFFF). The bytes never carry a raw
//! U+202E or U+2028; a parser reads back exactly the same string. `--json`, runs.json, the SSE events, the NDJSON node
//! transport, the facto request and the run log's lines all go through it. Canonical JSON that is hashed or signed
//! (`digest`, `approval`'s canon, `env`, the node event id, `ops`' ticket) is NOT written here: it stays serde_json's
//! plain form, byte for byte, or every digest and signature would change.
//!
//! What the source test (`tests::no_output_outside_out`) cannot catch, so a reviewer still has to:
//! - a panic message carrying outside text: the default hook prints it raw, so `install_panic_hook` (called first in
//!   main) replaces it with one that prints the payload through `Shown`. A panic before main, or in a process that does
//!   not call it, is not covered;
//! - a child given `Stdio::inherit()` (the default for `Command::status()`/`spawn()` without `.stdout(..)`/`.stderr(..)`)
//!   writes to the terminal without praxis seeing its bytes. `injob`'s `once` pipes its child for that reason; `run`
//!   pipes every job; a new spawn must be checked by hand;
//! - output through a file descriptor praxis did not open by name (an fd number from the environment, `libc::write`),
//!   through `/dev/tty` (not a pattern: `approval::this_start` opens it read-only to name the terminal), or a writer
//!   handed in from outside src/ (the tests' own);
//! - a print in a `#[cfg(test)]` module, which the test skips (test output is not praxis's output);
//! - what a consumer we do not own does with decoded JSON fields: boundary 2 makes the bytes safe to show, the decoded
//!   string still holds the hidden character (that is what lossless means). Our own renderers (the CLI, the page's JS
//!   `shown()`) escape it again.
use crate::chitin::Shown;
use serde::Serialize;
use std::io::{self, Write};

/// Which of praxis's own streams a line goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Out,
    Err,
}

/// The one place bytes reach stdout or stderr. Locked, so a line from another thread never lands inside it.
fn emit(s: Stream, bytes: &[u8]) -> io::Result<()> {
    match s {
        Stream::Out => {
            let mut o = io::stdout().lock();
            o.write_all(bytes).and_then(|_| o.flush())
        }
        Stream::Err => {
            let mut e = io::stderr().lock();
            e.write_all(bytes).and_then(|_| e.flush())
        }
    }
}

fn joined(ls: &[Shown]) -> Vec<u8> {
    let mut b = String::new();
    for l in ls {
        b.push_str(l.as_str());
        b.push('\n');
    }
    b.into_bytes()
}

/// One line (a `Shown` is one line: its newlines are escaped).
pub fn line(s: Stream, l: &Shown) {
    lines(s, std::slice::from_ref(l));
}

/// Several lines, written at once.
pub fn lines(s: Stream, ls: &[Shown]) {
    let _ = emit(s, &joined(ls));
}

/// Praxis's own constant text (USAGE, CAPABILITIES): its lines as written. `Shown::constant` still escapes anything
/// hidden in it, so a stray control in a literal shows instead of acting.
pub fn block(s: Stream, text: &'static str) {
    let ls: Vec<Shown> = text.lines().map(Shown::constant).collect();
    lines(s, &ls);
}

/// Bytes another program wrote, as display text: each line a `Shown` (lossy UTF-8; a CR, a bidi control or a U+2028
/// in it is escaped, so it stays one line).
pub fn text(s: Stream, bytes: &[u8]) {
    let ls: Vec<Shown> = String::from_utf8_lossy(bytes).lines().map(Shown::new).collect();
    if !ls.is_empty() {
        lines(s, &ls);
    }
}

/// One line another program wrote (its bytes without the '\n'; a trailing CR is dropped, as `str::lines` does), as
/// display text: always exactly one line, an empty one too.
pub fn text_line(s: Stream, l: &[u8]) {
    let t = String::from_utf8_lossy(l);
    line(s, &Shown::new(t.strip_suffix('\r').unwrap_or(&t)));
}

/// One line another program wrote, as data: re-escaped losslessly when it is JSON, else a `Shown`. Exactly one line.
pub fn data_line(s: Stream, l: &[u8]) {
    let t = String::from_utf8_lossy(l);
    let t = t.strip_suffix('\r').unwrap_or(&t);
    line(s, &escape_json_text(t).map_or_else(|| Shown::new(t), |j| Shown::new(&j)));
}

/// Bytes another program wrote, as data (gh's answer to the calling script, an NDJSON request): each line that is JSON
/// is re-escaped losslessly (`escape_json_text`), any other line is a `Shown`.
pub fn data(s: Stream, bytes: &[u8]) {
    let _ = try_data(s, bytes);
}

/// `data`, saying whether the write failed (a carrier that must know, such as `sync-node --request`).
pub fn try_data(s: Stream, bytes: &[u8]) -> io::Result<()> {
    let ls = data_lines(bytes);
    if ls.is_empty() {
        return Ok(());
    }
    emit(s, &joined(&ls))
}

fn data_lines(bytes: &[u8]) -> Vec<Shown> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(|l| match escape_json_text(l) {
            // No hidden character is left in it, so `Shown::new` changes nothing: it only types it.
            Some(j) => Shown::new(&j),
            None => Shown::new(l),
        })
        .collect()
}

/// Runs `f` with a writer to stdout for NDJSON (the node-serve answer). Each complete line is passed through `data`, so
/// a line that is JSON is re-escaped losslessly and any other line is a `Shown`; a write error is returned to `f`.
pub fn with_ndjson_stdout<R>(f: impl FnOnce(&mut dyn Write) -> R) -> R {
    let mut w = Ndjson { buf: vec![], s: Stream::Out };
    let r = f(&mut w);
    let _ = w.finish();
    r
}

struct Ndjson {
    buf: Vec<u8>,
    s: Stream,
}

impl Ndjson {
    fn finish(&mut self) -> io::Result<()> {
        let rest = std::mem::take(&mut self.buf);
        try_data(self.s, &rest)
    }
}

impl Write for Ndjson {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(b);
        while let Some(i) = self.buf.iter().position(|&x| x == b'\n') {
            let l: Vec<u8> = self.buf.drain(..=i).collect();
            try_data(self.s, &l)?;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Replaces the default panic hook, which prints the payload raw (a panic message can carry outside text), with one
/// that prints it as one `Shown` line on stderr. Called first in main.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let p = info.payload();
        let what = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "no message".into());
        let at = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
        line(Stream::Err, &Shown::new(&format!("praxis: panicked{at}: {what}")));
    }));
}

/// `chitin::hidden`, the one table: what `Shown` escapes is what the JSON writer escapes.
pub(crate) fn hidden(c: char) -> bool {
    crate::chitin::hidden(c)
}

/// `\uXXXX` for `c`, as a JSON string escape: one unit, or a surrogate pair above U+FFFF.
fn push_json_escape(o: &mut String, c: char) {
    let mut u = [0u16; 2];
    for unit in c.encode_utf16(&mut u) {
        o.push_str(&format!("\\u{:04X}", unit));
    }
}

/// The serde_json formatter of boundary 2: a string fragment is written as is except each hidden character, which
/// becomes `\uXXXX` (serde_json has already escaped `"`, `\` and U+0000–U+001F before a fragment gets here).
pub struct Escaping;

impl serde_json::ser::Formatter for Escaping {
    fn write_string_fragment<W>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        let mut start = 0;
        for (i, c) in fragment.char_indices() {
            if hidden(c) {
                writer.write_all(fragment[start..i].as_bytes())?;
                let mut e = String::new();
                push_json_escape(&mut e, c);
                writer.write_all(e.as_bytes())?;
                start = i + c.len_utf8();
            }
        }
        writer.write_all(fragment[start..].as_bytes())
    }
}

/// `v` as compact JSON through `Escaping`.
pub fn json_bytes<T: Serialize + ?Sized>(v: &T) -> serde_json::Result<Vec<u8>> {
    let mut b = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut b, Escaping);
    v.serialize(&mut ser)?;
    Ok(b)
}

/// `v` as compact JSON through `Escaping`, as a string.
pub fn json<T: Serialize + ?Sized>(v: &T) -> serde_json::Result<String> {
    // serde_json writes only UTF-8, and `Escaping` writes whole characters or ASCII.
    Ok(String::from_utf8(json_bytes(v)?).expect("serde_json writes UTF-8"))
}

/// `v` as one JSON line on `s` (`--json`, `query`).
pub fn json_line<T: Serialize + ?Sized>(s: Stream, v: &T) -> serde_json::Result<()> {
    let mut b = json_bytes(v)?;
    b.push(b'\n');
    let _ = emit(s, &b);
    Ok(())
}

/// `v` as one JSON line on a writer praxis was handed (the NDJSON transport, a socket).
pub fn json_line_to<T: Serialize + ?Sized>(w: &mut dyn Write, v: &T) -> io::Result<()> {
    let mut b = json_bytes(v).map_err(io::Error::other)?;
    b.push(b'\n');
    w.write_all(&b)
}

/// A JSON text another program wrote, re-escaped as `Escaping` would have written it: every hidden character inside a
/// string becomes `\uXXXX`, and whitespace between tokens (a tab, a CR) becomes a space. Lossless: it parses to the same
/// value, keys in the same order. None when `t` is not one JSON value.
pub fn escape_json_text(t: &str) -> Option<String> {
    serde_json::from_str::<serde::de::IgnoredAny>(t).ok()?;
    let mut o = String::with_capacity(t.len());
    let (mut in_str, mut esc) = (false, false);
    for c in t.chars() {
        if in_str {
            if esc {
                esc = false;
                o.push(c);
            } else if c == '\\' {
                esc = true;
                o.push(c);
            } else if c == '"' {
                in_str = false;
                o.push(c);
            } else if hidden(c) {
                push_json_escape(&mut o, c);
            } else {
                o.push(c);
            }
        } else if c == '"' {
            in_str = true;
            o.push(c);
        } else if c.is_whitespace() {
            // Only JSON's own whitespace can be here (the parse above checked it).
            o.push(' ');
        } else {
            o.push(c);
        }
    }
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every file in src/, read at compile time. `src_list_is_every_file` checks this list against the directory, so a
    /// new file cannot escape the scan.
    const SOURCES: &[(&str, &str)] = &[
        ("approval.rs", include_str!("approval.rs")),
        ("chitin.rs", include_str!("chitin.rs")),
        ("clock.rs", include_str!("clock.rs")),
        ("digest.rs", include_str!("digest.rs")),
        ("env.rs", include_str!("env.rs")),
        ("facto.rs", include_str!("facto.rs")),
        ("fold.rs", include_str!("fold.rs")),
        ("import.rs", include_str!("import.rs")),
        ("injob.rs", include_str!("injob.rs")),
        ("journal.rs", include_str!("journal.rs")),
        ("lib.rs", include_str!("lib.rs")),
        ("live.rs", include_str!("live.rs")),
        ("main.rs", include_str!("main.rs")),
        ("model.rs", include_str!("model.rs")),
        ("name.rs", include_str!("name.rs")),
        ("nodesync.rs", include_str!("nodesync.rs")),
        ("ops.rs", include_str!("ops.rs")),
        ("out.rs", include_str!("out.rs")),
        ("page.rs", include_str!("page.rs")),
        ("place.rs", include_str!("place.rs")),
        ("policy.rs", include_str!("policy.rs")),
        ("remote.rs", include_str!("remote.rs")),
        ("report.rs", include_str!("report.rs")),
        ("run.rs", include_str!("run.rs")),
        ("sandbox.rs", include_str!("sandbox.rs")),
        ("secrets.rs", include_str!("secrets.rs")),
        ("widening.rs", include_str!("widening.rs")),
    ];

    /// What only out.rs may write. A `write!`/`writeln!`/`write_all` to a stdout or stderr handle needs one of the
    /// handle patterns on the way, so it is caught by them.
    const FORBIDDEN: &[&str] = &[
        "println!",
        "eprintln!",
        "print!",
        "eprint!",
        "dbg!",
        "io::stdout",
        "io::stderr",
        "stdout()",
        "stderr()",
        "from_raw_fd(1)",
        "from_raw_fd(2)",
        "\"/dev/stdout\"",
        "\"/dev/stderr\"",
    ];

    /// `file:line: text` for each forbidden pattern in `src` outside its `#[cfg(test)]` module (the line `#[cfg(test)]`
    /// at column 0 followed by a `mod tests`/`pub mod tests` line, to the end of the file) and outside `//` comment lines.
    fn sites(name: &str, src: &str) -> Vec<String> {
        let all: Vec<&str> = src.lines().collect();
        let end = (0..all.len())
            .find(|&i| all[i] == "#[cfg(test)]" && all.get(i + 1).is_some_and(|n| n.starts_with("mod tests") || n.starts_with("pub mod tests")))
            .unwrap_or(all.len());
        let mut found = vec![];
        for (i, l) in all[..end].iter().enumerate() {
            if l.trim_start().starts_with("//") {
                continue;
            }
            if FORBIDDEN.iter().any(|p| l.contains(p)) {
                found.push(format!("{name}:{}: {}", i + 1, l.trim()));
            }
        }
        found
    }

    #[test]
    fn no_output_outside_out() {
        let found: Vec<String> = SOURCES.iter().filter(|(n, _)| *n != "out.rs").flat_map(|(n, s)| sites(n, s)).collect();
        assert!(found.is_empty(), "stdout/stderr or a print macro outside src/out.rs; write through out::line/lines/block/json:\n{}", found.join("\n"));
    }

    #[test]
    fn the_scan_catches_what_it_names() {
        let bad = "fn f() {\n    println!(\"x\");\n    let _ = writeln!(std::io::stderr().lock(), \"y\");\n    // println! in a comment\n    let o = stdout();\n}\n#[cfg(test)]\nmod tests {\n    fn g() { println!(\"in a test\"); }\n}\n";
        let found = sites("bad.rs", bad);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].starts_with("bad.rs:2:") && found[1].starts_with("bad.rs:3:") && found[2].starts_with("bad.rs:5:"), "{found:?}");
    }

    #[test]
    fn src_list_is_every_file() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
            .expect("src/ can be read")
            .map(|e| e.expect("a src/ entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".rs"))
            .collect();
        on_disk.sort();
        let listed: Vec<String> = SOURCES.iter().map(|(n, _)| n.to_string()).collect();
        assert_eq!(listed, on_disk, "add the new file to out.rs's SOURCES so its output is scanned");
        let dirs: Vec<String> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).filter(|e| e.path().is_dir()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert!(dirs.is_empty(), "src/ has subdirectories the scan does not read: {dirs:?}");
    }

    const HIDDEN_SAMPLES: &[char] = &['\u{202E}', '\u{2028}', '\u{200B}', '\u{E0001}', '\n', '\u{85}', '\u{FE0F}'];

    #[test]
    fn json_escapes_every_hidden_char_and_reads_back_the_same() {
        for &c in HIDDEN_SAMPLES {
            let s = format!("a{c}b");
            let v = serde_json::json!({ "k": s, format!("key{c}"): [s.clone()] });
            let t = json(&v).unwrap();
            assert!(!t.chars().any(hidden), "{c:?}: {t}");
            let back: serde_json::Value = serde_json::from_str(&t).unwrap();
            assert_eq!(back, v, "{c:?}: lossless");
            assert_eq!(back["k"].as_str(), Some(s.as_str()));
        }
        assert_eq!(json("\u{E0001}").unwrap(), "\"\\uDB40\\uDC01\"", "a surrogate pair above U+FFFF");
        assert_eq!(json("\u{202E}").unwrap(), "\"\\u202E\"");
        assert_eq!(json("\n").unwrap(), "\"\\n\"", "serde_json's own escapes are unchanged");
        assert_eq!(json("plain é ✓").unwrap(), serde_json::to_string("plain é ✓").unwrap(), "visible text is written as serde_json writes it");
    }

    #[test]
    fn json_text_from_another_program_is_re_escaped_losslessly() {
        let t = "{\"b\":\"x\u{202E}y\",\t\"a\":[\"\u{2028}\",\"\\\"q\u{E0001}\"]}\r";
        let e = escape_json_text(t).unwrap();
        assert!(!e.chars().any(hidden), "{e}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&e).unwrap(), serde_json::from_str::<serde_json::Value>(t).unwrap());
        assert!(e.find("\"b\"").unwrap() < e.find("\"a\"").unwrap(), "keys keep their order: {e}");
        assert_eq!(escape_json_text("merged"), None);
        assert_eq!(data_lines(b"merged\n{\"id\":1}\nx\xE2\x80\xAEy\n").iter().map(Shown::as_str).collect::<Vec<_>>(), vec!["merged", "{\"id\":1}", "x\\u{202E}y"]);
    }

    #[test]
    fn hidden_is_shown_s_table() {
        for c in ['\u{0}', '\u{1F}', '\u{7F}', '\u{9F}', '\u{AD}', '\u{2029}', '\u{FEFF}', '\u{E0FFF}'] {
            assert!(hidden(c), "{c:?}");
        }
        for c in ['a', ' ', '~', 'é', '\u{A0}', '✓', '\u{1F600}'] {
            assert!(!hidden(c), "{c:?}");
        }
    }
}
