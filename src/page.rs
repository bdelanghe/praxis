//! The run list as a tailnet page (`praxis serve-runs`): one concern, no scrolling, a JSON API, WebMCP, and
//! server-sent events that fire only when the list changes, so a session is woken and never polls.
//! Std only: a small HTTP/1.1 server on a TcpListener, loopback by default. No TLS here; Caddy puts the tailnet
//! name in front.
//!
//! GET /            the page: a heading and the newest runs as a plain list, then how many more and a link to the rest
//! GET /runs.json   the same JSON as `praxis runs --json` (`?skip=N` pages it, 100 at a time)
//! GET /events      server-sent events: `event: runs`, `id:` the list's digest, `data:` the JSON, only on a change
//!
//! Nothing here looks on a timer. The record is the event source: every write to it wakes its subscribers
//! (`Journal::subscribe`), and the server looks at the list only then.
use crate::chitin::Shown;
use crate::digest::sha256_hex;
use crate::fold::{Page, RunRow, MAX_PAGE};
use crate::ops::run_list_line;
use anyhow::Result;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Where the page listens unless PRAXIS_RUNS_ADDR says otherwise: loopback only.
pub const DEFAULT_ADDR: &str = "127.0.0.1:8790";
/// How many runs the page shows: as many as fit on one screen, so it never scrolls.
pub const PAGE_RUNS: usize = 10;

const TEXT: &str = "text/plain; charset=utf-8";

/// The run list as JSON: the one serializer behind `praxis runs --json`, GET /runs.json and the SSE `data:`. It is
/// written by the one JSON writer (`out::json`), so a hidden character in a run's text is a `\uXXXX` escape in the
/// bytes and the same character once parsed.
pub fn runs_json(rows: &[RunRow]) -> String {
    crate::out::json(rows).expect("a run row always serializes")
}

/// A list's digest (sha256 of its `runs_json`, the escaped bytes as served): the id of the event that carries it.
/// Every digest here (`look`, GET /, the client's `since`) is taken over `runs_json`'s output, so they agree; it names
/// a list for the event stream only and is never signed or compared with a canonical digest.
pub fn list_digest(json: &str) -> String {
    sha256_hex(json.as_bytes())
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

const STYLE: &str = "html,body{height:100%;margin:0;overflow:hidden}body{font:16px/1.5 system-ui,sans-serif;padding:1rem;box-sizing:border-box}li{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}";

/// `shown()` is `chitin::Shown` for the page: every character in `HIDDEN` (the ranges of chitin's `hidden`, kept equal by
/// the test `the_page_hides_what_shown_hides`) becomes a visible `\u{XXXX}`. Every text the page renders from what it
/// fetched goes through it: the fresh list's text nodes before they replace the old ones.
const HIDDEN_RANGES: &str = "[[0x0,0x1F],[0x7F,0x9F],[0xAD,0xAD],[0x34F,0x34F],[0x600,0x605],[0x61C,0x61C],[0x6DD,0x6DD],[0x70F,0x70F],[0x890,0x891],[0x8E2,0x8E2],[0x115F,0x1160],[0x17B4,0x17B5],[0x180B,0x180F],[0x200B,0x200F],[0x2028,0x202E],[0x2060,0x206F],[0x3164,0x3164],[0xFE00,0xFE0F],[0xFEFF,0xFEFF],[0xFFA0,0xFFA0],[0xFFF0,0xFFFB],[0x110BD,0x110BD],[0x110CD,0x110CD],[0x13430,0x1343F],[0x1BCA0,0x1BCA3],[0x1D173,0x1D17A],[0xE0000,0xE0FFF]]";

/// WebMCP: a read tool, `praxis_runs`, that returns /runs.json; then the event stream, which swaps in the new list
/// when it changes. Both only where the browser has them. `SINCE` is the digest of the list the page shows;
/// `HIDDEN_RANGES` is replaced by the table above.
const SCRIPT: &str = r#"(function () {
  var HIDDEN = HIDDEN_RANGES;
  function hidden(u) {
    for (var i = 0; i < HIDDEN.length; i++) { if (u >= HIDDEN[i][0] && u <= HIDDEN[i][1]) { return true; } }
    return false;
  }
  function shown(s) {
    var o = "";
    for (var ch of String(s)) {
      var u = ch.codePointAt(0);
      if (hidden(u)) { var h = u.toString(16).toUpperCase(); while (h.length < 4) { h = "0" + h; } o += "\\u{" + h + "}"; }
      else { o += ch; }
    }
    return o;
  }
  function showAll(el) {
    var w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT), n;
    while ((n = w.nextNode())) { n.nodeValue = shown(n.nodeValue); }
    return el;
  }
  var mc = navigator.modelContext;
  var tool = {
    name: "praxis_runs",
    description: "The Praxis run list, newest first, as JSON: the same as praxis runs --json. skip pages through it, 100 at a time.",
    inputSchema: { type: "object", properties: { skip: { type: "integer", minimum: 0 } } },
    annotations: { readOnlyHint: true },
    execute: function (args) {
      var skip = args && args.skip ? "?skip=" + Math.floor(args.skip) : "";
      return fetch("runs.json" + skip).then(function (r) { return r.text(); }).then(function (t) {
        return { content: [{ type: "text", text: t }] };
      });
    }
  };
  if (mc && typeof mc.registerTool === "function") { mc.registerTool(tool); }
  else if (mc && typeof mc.provideContext === "function") { mc.provideContext({ tools: [tool] }); }
  if (typeof EventSource !== "function") { return; }
  new EventSource("events?since=SINCE").addEventListener("runs", function () {
    fetch(location.pathname).then(function (r) { return r.text(); }).then(function (t) {
      var fresh = new DOMParser().parseFromString(t, "text/html").getElementById("list");
      if (fresh) { document.getElementById("list").replaceWith(showAll(fresh)); }
      document.getElementById("status").textContent = "The run list changed.";
    });
  });
})();"#;

/// The page: a heading, at most `cap` runs newest first as a plain list (each the same line as `praxis runs`),
/// then how many more there are with a link to the JSON for the rest. No table. `digest` is the digest of the list
/// it shows: its event stream starts from it, so a change made while the page loaded still arrives.
pub fn html(rows: &[RunRow], total: usize, cap: usize, digest: &str) -> String {
    let shown = &rows[..rows.len().min(cap)];
    let more = total.saturating_sub(shown.len());
    let mut list = String::from("<main id=\"list\">\n");
    list.push_str(&match total {
        0 => "<p>No runs.</p>\n".to_string(),
        1 => "<p>1 run.</p>\n".to_string(),
        n => format!("<p>{n} runs, newest first.</p>\n"),
    });
    if !shown.is_empty() {
        list.push_str("<ul>\n");
        for r in shown {
            list.push_str(&format!("<li>{}</li>\n", esc(Shown::new(&run_list_line(r)).as_str())));
        }
        list.push_str("</ul>\n");
    }
    if more > 0 {
        let at_a_time = if more > MAX_PAGE { format!(", {MAX_PAGE} at a time") } else { String::new() };
        list.push_str(&format!("<p>And {more} more in <a href=\"runs.json?skip={}\">the run list as JSON</a>{at_a_time}.</p>\n", shown.len()));
    }
    list.push_str("</main>\n");
    let digest: String = digest.chars().filter(char::is_ascii_hexdigit).collect();
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Praxis runs</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<h1>Praxis runs</h1>\n{list}<p id=\"status\" aria-live=\"polite\"></p>\n<script>{}</script>\n</body>\n</html>\n",
        SCRIPT.replace("HIDDEN_RANGES", HIDDEN_RANGES).replace("SINCE", &digest)
    )
}

/// What the server serves from: one page of the run list (newest first), and how many runs there are in all.
pub type Source = dyn Fn(Page) -> Result<(Vec<RunRow>, usize)> + Send + Sync;

/// Blocks until the record may have changed (`journal::wait_change`); false when it can no longer tell.
pub type Wake = dyn FnMut() -> bool + Send;

pub struct Config {
    /// How long an event stream may stay quiet before a comment line (not an event) checks the client is there.
    pub keepalive: Duration,
    /// Connections at once; one more is told 503 and closed.
    pub max_clients: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config { keepalive: Duration::from_secs(30), max_clients: 64 }
    }
}

/// The list as last looked at.
struct Latest {
    digest: String,
    json: String,
}

struct Shared {
    source: Box<Source>,
    latest: Mutex<Latest>,
    changed: Condvar,
    clients: AtomicUsize,
    cfg: Config,
}

/// Serves the run list on `listener` until the process ends. It looks at the list once, then once each time `wake`
/// returns (a write to the record), and logs each look through `log`: what it saw and what it waits for next. Event
/// streams wait on those looks and are written to only when the list's digest changes; a client is never told to poll.
pub fn serve(listener: TcpListener, source: Box<Source>, mut wake: Box<Wake>, cfg: Config, log: Box<dyn Fn(&str) + Send + Sync>) -> Result<()> {
    let shared = Arc::new(Shared { source, latest: Mutex::new(Latest { digest: String::new(), json: String::new() }), changed: Condvar::new(), clients: AtomicUsize::new(0), cfg });
    log(&look(&shared));
    let looker = shared.clone();
    std::thread::spawn(move || {
        while wake() {
            log(&look(&looker));
        }
        log("the record can no longer wake this server; the list stays as last looked at");
    });
    for conn in listener.incoming() {
        let Ok(mut c) = conn else { continue };
        if shared.clients.fetch_add(1, Ordering::SeqCst) >= shared.cfg.max_clients {
            shared.clients.fetch_sub(1, Ordering::SeqCst);
            let _ = c.set_write_timeout(Some(Duration::from_secs(5)));
            let _ = respond_text(&mut c, "503 Service Unavailable", &Shown::constant("too many connections at once"));
            continue;
        }
        let sh = shared.clone();
        std::thread::spawn(move || {
            let _ = handle(&sh, c);
            sh.clients.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// One look at the run list: if its digest changed, keep it and wake every event stream. Returns the log line.
fn look(sh: &Shared) -> String {
    let what = match (sh.source)(Page::first()) {
        Ok((rows, _)) => {
            let json = runs_json(&rows);
            let digest = list_digest(&json);
            let mut l = sh.latest.lock().unwrap_or_else(|e| e.into_inner());
            let what = if l.digest.is_empty() {
                format!("read it ({} runs)", rows.len())
            } else if l.digest == digest {
                "unchanged".to_string()
            } else {
                "changed; woke every event stream".to_string()
            };
            if l.digest != digest {
                *l = Latest { digest, json };
                sh.changed.notify_all();
            }
            what
        }
        Err(e) => format!("could not read it ({e:#})"),
    };
    format!("looked at the run list: {what}; next look when the record changes")
}

/// A text/plain body: one `Shown` line, so an error chain in it cannot carry a hidden character or a second line.
fn respond_text(c: &mut TcpStream, status: &str, body: &Shown) -> std::io::Result<()> {
    respond(c, status, TEXT, &format!("{body}\n"))
}

/// A body of praxis's own making: the page (`html`, its text through `Shown`) or JSON (`runs_json`, through `out::json`).
fn respond(c: &mut TcpStream, status: &str, ctype: &str, body: &str) -> std::io::Result<()> {
    write!(c, "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len())?;
    c.flush()
}

fn handle(sh: &Shared, mut c: TcpStream) -> std::io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    c.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > 16 * 1024 {
            return respond_text(&mut c, "431 Request Header Fields Too Large", &Shown::constant("the request head is too large"));
        }
        let n = c.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let first = head.split("\r\n").next().unwrap_or("");
    let mut parts = first.split(' ');
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let header = |name: &str| head.split("\r\n").skip(1).find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()));
    if method != "GET" {
        return respond_text(&mut c, "405 Method Not Allowed", &Shown::constant("GET only"));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let param = |k: &str| query.split('&').find_map(|kv| kv.split_once('=').filter(|(a, _)| *a == k).map(|(_, v)| v.to_string()));
    match path {
        "/" => match (sh.source)(Page::first()) {
            Ok((rows, total)) => respond(&mut c, "200 OK", "text/html; charset=utf-8", &html(&rows, total, PAGE_RUNS, &list_digest(&runs_json(&rows)))),
            Err(e) => respond_text(&mut c, "500 Internal Server Error", &Shown::new(&format!("could not read the run list: {e:#}"))),
        },
        "/runs.json" => {
            let skip = match param("skip").map(|s| s.parse::<usize>()) {
                None => 0,
                Some(Ok(n)) => n,
                Some(Err(_)) => return respond_text(&mut c, "400 Bad Request", &Shown::constant("skip is a whole number")),
            };
            match (sh.source)(Page { skip, limit: MAX_PAGE }) {
                Ok((rows, _)) => respond(&mut c, "200 OK", "application/json", &runs_json(&rows)),
                Err(e) => respond_text(&mut c, "500 Internal Server Error", &Shown::new(&format!("could not read the run list: {e:#}"))),
            }
        }
        "/events" => events(sh, c, header("Last-Event-ID").or_else(|| param("since"))),
        _ => respond_text(&mut c, "404 Not Found", &Shown::constant("not here: the run list is at /, /runs.json and /events")),
    }
}

/// An event stream. It starts from `since` (the digest of the list the client has: Last-Event-ID, or ?since=),
/// else from the list as last looked at, and sends an event only when the list's digest differs from the last
/// one it sent. A quiet stream gets a comment line every `keepalive`, which wakes no listener.
fn events(sh: &Shared, mut c: TcpStream, since: Option<String>) -> std::io::Result<()> {
    let mut seen = {
        let l = sh.latest.lock().unwrap_or_else(|e| e.into_inner());
        since.filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).unwrap_or_else(|| l.digest.clone())
    };
    c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\r\n")?;
    c.flush()?;
    loop {
        let l = sh.latest.lock().unwrap_or_else(|e| e.into_inner());
        let (l, _) = sh.changed.wait_timeout_while(l, sh.cfg.keepalive, |l| l.digest.is_empty() || l.digest == seen).unwrap_or_else(|e| e.into_inner());
        let msg = if !l.digest.is_empty() && l.digest != seen {
            seen = l.digest.clone();
            format!("id: {}\nevent: runs\ndata: {}\n\n", l.digest, l.json)
        } else {
            ":\n\n".to_string()
        };
        drop(l);
        c.write_all(msg.as_bytes())?;
        c.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Boundary, RunState};
    use std::net::SocketAddr;
    use std::sync::mpsc;
    use std::time::Instant;

    fn row(n: usize) -> RunRow {
        RunRow {
            name: format!("tidy/job-{n}"),
            id: format!("{n:012x}"),
            job: format!("a{n:011x}"),
            state: RunState::Done,
            dry: false,
            node: "phobos".into(),
            boundary: Boundary::Session,
            owner: "seat-a".into(),
            pid: Some(100 + n as u32),
            started_at: format!("2026-12-10T10:{:02}:00Z", n % 60),
            ended_at: Some(format!("2026-12-10T10:{:02}:30Z", n % 60)),
            exit: Some(0),
            log: String::new(),
            last_line: format!("line {n} <b>"),
            source: String::new(),
        }
    }

    /// A test server on a free loopback port over `rows`. It looks once, then each time the test wakes it, standing
    /// in for a write to the record; each look's log line comes back on `looks`.
    struct Server {
        addr: SocketAddr,
        waker: mpsc::Sender<()>,
        looks: mpsc::Receiver<String>,
    }

    impl Server {
        /// The next look's log line. The timeout only bounds a broken server; nothing waits on a timer to pass.
        fn next_look(&self) -> String {
            self.looks.recv_timeout(Duration::from_secs(10)).expect("the server looked")
        }
        /// Wakes the server as a write to the record would, and returns that look's log line.
        fn wake(&self) -> String {
            self.waker.send(()).unwrap();
            self.next_look()
        }
    }

    fn start(rows: Arc<Mutex<Vec<RunRow>>>) -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (waker, woken) = mpsc::channel::<()>();
        let (said, looks) = mpsc::channel::<String>();
        let said = Mutex::new(said);
        let cfg = Config { keepalive: Duration::from_secs(3600), max_clients: 8 };
        let source = move |p: Page| -> Result<(Vec<RunRow>, usize)> {
            let v = rows.lock().unwrap().clone();
            let n = v.len();
            Ok((v.into_iter().skip(p.skip).take(p.limit).collect(), n))
        };
        let log = move |line: &str| {
            let _ = said.lock().unwrap().send(line.to_string());
        };
        std::thread::spawn(move || serve(l, Box::new(source), Box::new(move || woken.recv().is_ok()), cfg, Box::new(log)));
        let srv = Server { addr, waker, looks };
        assert!(srv.next_look().starts_with("looked at the run list: read it"));
        srv
    }

    fn get(addr: SocketAddr, path: &str) -> (String, String) {
        let mut c = TcpStream::connect(addr).unwrap();
        write!(c, "GET {path} HTTP/1.1\r\nHost: praxis\r\nConnection: close\r\n\r\n").unwrap();
        let mut raw = String::new();
        c.read_to_string(&mut raw).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        (head.to_string(), body.to_string())
    }

    /// Reads whatever the stream has sent, waiting at most 50 ms for more.
    fn drain(c: &mut TcpStream, got: &mut String) {
        c.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut b = [0u8; 8192];
        while let Ok(n) = c.read(&mut b) {
            if n == 0 {
                break;
            }
            got.push_str(&String::from_utf8_lossy(&b[..n]));
        }
    }

    fn open_events(addr: SocketAddr, path: &str) -> (TcpStream, String) {
        let mut c = TcpStream::connect(addr).unwrap();
        write!(c, "GET {path} HTTP/1.1\r\nHost: praxis\r\nAccept: text/event-stream\r\n\r\n").unwrap();
        let mut got = String::new();
        let until = Instant::now() + Duration::from_secs(10);
        while !got.contains("\r\n\r\n") {
            assert!(Instant::now() < until, "no response head: {got:?}");
            drain(&mut c, &mut got);
        }
        (c, got)
    }

    #[test]
    fn the_page_caps_its_runs_and_says_how_many_more() {
        let rows: Vec<RunRow> = (0..15).map(row).collect();
        let d = list_digest(&runs_json(&rows));
        let page = html(&rows, 15, 10, &d);
        assert_eq!(page.matches("<li>").count(), 10, "{page}");
        assert!(page.contains("<p>And 5 more in <a href=\"runs.json?skip=10\">"), "{page}");
        assert!(page.contains("<h1>Praxis runs</h1>") && page.contains("<ul>") && !page.contains("<table"), "a heading and a list, no table");
        assert!(page.contains(&format!("<li>{}</li>", esc(&run_list_line(&rows[0])))), "each item is its line from praxis runs");
        assert!(page.contains("line 0 &lt;b&gt;") && !page.contains("<b>"), "run text is escaped");
        assert!(page.contains("overflow:hidden"), "the page does not scroll");
        assert!(page.contains("navigator.modelContext") && page.contains("\"praxis_runs\"") && page.contains("fetch(\"runs.json\""), "WebMCP read tool");
        assert!(page.contains(&format!("events?since={d}")), "the event stream starts from the list the page shows");
        let few = html(&rows[..3], 3, 10, &d);
        assert_eq!(few.matches("<li>").count(), 3);
        assert!(few.contains("<p>3 runs, newest first.</p>") && !few.contains("<p>And "), "{few}");
        assert!(html(&[], 0, 10, &d).contains("<p>No runs.</p>"));
    }

    #[test]
    fn the_json_api_is_the_cli_serializer() {
        let rows = Arc::new(Mutex::new((0..3).map(row).collect::<Vec<_>>()));
        let addr = start(rows.clone()).addr;
        let (head, body) = get(addr, "/runs.json");
        assert!(head.starts_with("HTTP/1.1 200 OK") && head.contains("application/json"), "{head}");
        assert_eq!(body, runs_json(&rows.lock().unwrap()));
        assert_eq!(get(addr, "/runs.json?skip=2").1, runs_json(&rows.lock().unwrap()[2..]));
        assert!(get(addr, "/runs.json?skip=x").0.starts_with("HTTP/1.1 400"));
        let (head, page) = get(addr, "/");
        assert!(head.contains("text/html") && page.contains("<li>tidy/job-0: done, apply, on phobos (session), run 000000000000; last line: line 0 &lt;b&gt;</li>"), "{page}");
        assert!(get(addr, "/nope").0.starts_with("HTTP/1.1 404"));
    }

    /// Reads the stream until it has sent `n` events. The read timeout only bounds a broken server.
    fn read_events(c: &mut TcpStream, got: &mut String, n: usize) {
        let until = Instant::now() + Duration::from_secs(10);
        while got.matches("event: runs").count() < n {
            assert!(Instant::now() < until, "{n} events never came: {got:?}");
            drain(c, got);
        }
    }

    fn event(json: &str) -> String {
        format!("id: {}\nevent: runs\ndata: {json}\n\n", list_digest(json))
    }

    #[test]
    fn the_event_stream_fires_once_for_a_change_and_never_for_an_unchanged_look() {
        let rows = Arc::new(Mutex::new(vec![row(1)]));
        let srv = start(rows.clone());
        let (mut c, mut got) = open_events(srv.addr, "/events");
        assert!(got.starts_with("HTTP/1.1 200 OK") && got.contains("Content-Type: text/event-stream"), "{got}");
        let unchanged = "looked at the run list: unchanged; next look when the record changes";
        // Writes to the record that leave the run list as it was, then one that changes it.
        for _ in 0..3 {
            assert_eq!(srv.wake(), unchanged);
        }
        rows.lock().unwrap().insert(0, row(2));
        assert_eq!(srv.wake(), "looked at the run list: changed; woke every event stream; next look when the record changes");
        read_events(&mut c, &mut got, 1);
        let first = runs_json(&rows.lock().unwrap());
        // The stream is in order: anything an unchanged look had sent would stand before this event.
        assert_eq!(got.split_once("\r\n\r\n").unwrap().1, event(&first), "one event for one change, none before it");
        for _ in 0..3 {
            assert_eq!(srv.wake(), unchanged);
        }
        rows.lock().unwrap().remove(1);
        assert!(srv.wake().starts_with("looked at the run list: changed;"));
        read_events(&mut c, &mut got, 2);
        let second = runs_json(&rows.lock().unwrap());
        assert_eq!(got.split_once("\r\n\r\n").unwrap().1, format!("{}{}", event(&first), event(&second)), "exactly one more event, for the second change");
        // A client that has an older list (the page's digest, or Last-Event-ID after a reconnect) gets the list at once.
        let (mut c2, mut got2) = open_events(srv.addr, &format!("/events?since={}", "0".repeat(64)));
        read_events(&mut c2, &mut got2, 1);
        assert_eq!(got2.split_once("\r\n\r\n").unwrap().1, event(&second));
    }

    /// The page's `HIDDEN` table is chitin's `hidden`, code point for code point, so the page's `shown()` and `Shown`
    /// cannot drift: a change to one table without the other fails here.
    #[test]
    fn the_page_hides_what_shown_hides() {
        let ranges: Vec<(u32, u32)> = HIDDEN_RANGES
            .trim_start_matches("[[")
            .trim_end_matches("]]")
            .split("],[")
            .map(|r| {
                let (lo, hi) = r.split_once(',').expect("lo,hi");
                let hex = |x: &str| u32::from_str_radix(x.trim().trim_start_matches("0x"), 16).expect("hex");
                (hex(lo), hex(hi))
            })
            .collect();
        assert!(ranges.windows(2).all(|w| w[0].1 + 1 < w[1].0), "sorted, disjoint and coalesced: {ranges:?}");
        for u in 0..=0x10FFFFu32 {
            let Some(c) = char::from_u32(u) else { continue };
            let in_js = ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&u));
            assert_eq!(in_js, crate::out::hidden(c), "U+{u:04X}: the page's table and chitin's hidden disagree");
        }
        let page = html(&[row(0)], 1, 10, "");
        assert!(page.contains(&format!("var HIDDEN = {HIDDEN_RANGES};")) && page.contains("showAll(fresh)"), "the page carries the table and renders fetched text through shown()");
    }

    #[test]
    fn hidden_characters_in_a_run_are_escaped_on_the_page_and_in_its_json() {
        let mut r = row(0);
        r.name = "tidy/\u{202E}evil\u{2028}x".into();
        let json = runs_json(std::slice::from_ref(&r));
        assert!(!json.contains('\u{202E}') && !json.contains('\u{2028}') && json.contains("\\u202E") && json.contains("\\u2028"), "{json}");
        let back: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(back[0]["name"].as_str(), Some(r.name.as_str()), "lossless");
        let page = html(std::slice::from_ref(&r), 1, 10, "");
        assert!(!page.contains('\u{202E}') && !page.contains('\u{2028}') && page.contains("tidy/\\u{202E}evil\\u{2028}x"), "{page}");
    }
}
