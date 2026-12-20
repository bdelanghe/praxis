//! The facto projection: the journal's facts as vertices and edges in graph `praxis`, written the way
//! Allie writes `ax-<host>` (POST /v1/graphs, /edge-types, /bulk/upsert on 127.0.0.1:8877).
//! The journal is the write-ahead record and stays authoritative; `sync` is idempotent (stable ids), so
//! it can be re-run, and a job queued while facto is down is simply "not yet in facto".
//!
//! Deviation from PLAN section 2, recorded in the report: facto's cypher dialect is unverified here, so
//! each Job and Sitting vertex also carries `state`, the fold of its State facts at sync time. It is a
//! projection (rewritten every sync), not a second source of truth; the State vertices keep the history.
use crate::clock;
use crate::fold::{job_link, sitting_link, Snapshot};
use crate::journal::Event;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub const GRAPH: &str = "praxis";
pub const DEFAULT_URL: &str = "http://127.0.0.1:8877";

pub const EDGE_TYPES: &[(&str, &str)] = &[
    ("has_script", "script_of"),
    ("has_manifest", "manifest_of"),
    ("in_sitting", "sitting_has"),
    ("has_state", "state_of"),
    ("has_run", "run_of"),
    ("used_approval", "approval_used_by"),
    ("approved_job", "approved_by"),
    ("supersedes", "superseded_by"),
    ("undo_script", "undo_script_of"),
    ("report_of", "has_report_fact"),
    ("on_node", "ran_report"),
    ("placed_on", "has_placed_job"),
];

fn time_ms(iso: &str) -> u64 {
    clock::parse_iso(iso).unwrap_or(0) * 1000
}

struct Batch {
    v: BTreeMap<String, Value>,
    e: BTreeMap<String, Value>,
}
impl Batch {
    fn vertex(&mut self, id: &str, label: &str, props: Value) -> String {
        self.v.insert(id.into(), json!({ "id": id, "labels": [label], "props": props }));
        id.to_string()
    }
    fn edge(&mut self, src: &str, label: &str, dst: &str, at: &str) {
        let id = format!("{src}>{label}>{dst}");
        self.e.insert(id.clone(), json!({ "id": id, "src_id": src, "dst_id": dst, "label": label, "time_ms": time_ms(at), "props": {} }));
    }
}

fn without_nulls(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.into_iter().filter(|(_, v)| !v.is_null()).collect()),
        other => other,
    }
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        if !v.is_null() {
            m.insert(k.into(), v);
        }
    }
    Value::Object(m)
}

/// The whole bulk-upsert body for the journal. Ids are stable, so re-sending is an update.
pub fn payload(events: &[Event]) -> Value {
    let snap = Snapshot::from_events(events);
    let mut b = Batch { v: BTreeMap::new(), e: BTreeMap::new() };
    let mut state_n: BTreeMap<String, u32> = BTreeMap::new();
    for ev in events {
        match ev {
            Event::JobQueued { at, job } => {
                let m = &job.manifest;
                let jid = format!("job:{}", job.id);
                b.vertex(&jid, "Job", obj(vec![
                    ("job_id", json!(job.id)), ("name", json!(job.name)), ("title", json!(job.title)), ("why", json!(job.why)), ("asker", json!(job.asker)), ("kind", json!(job.kind)),
                    ("created_at", json!(job.created_at)), ("digest", json!(job.digest())), ("boundary", json!(m.boundary.as_str())),
                    ("hands", json!(job.hands)), ("sitting", json!(job.sitting.as_ref().map(|s| s.id.clone()))), ("ord", json!(job.sitting.as_ref().map(|s| s.ord))),
                    ("link", json!(job_link(&job.id))), ("state", json!(snap.state_of(&job.id).as_str())),
                ]));
                let mid = format!("manifest:{}", job.id);
                b.vertex(&mid, "Manifest", obj(vec![
                    ("boundary", json!(m.boundary.as_str())), ("reason", json!(m.reason)), ("flake", json!(m.flake)), ("target", json!(m.target)), ("path", json!(m.path)), ("network", json!(m.network)),
                    ("mounts", json!(serde_json::to_string(&m.mounts).unwrap_or_default())), ("secrets", json!(m.secrets)), ("inputs", json!(serde_json::to_string(&m.inputs).unwrap_or_default())),
                    ("vars", json!(serde_json::to_string(&m.vars).unwrap_or_default())), ("effect", json!(m.effect)), ("undo", json!(m.undo)), ("timeout_secs", json!(m.timeout_secs)),
                ]));
                b.edge(&jid, "has_manifest", &mid, at);
                if let Some(sha) = &job.script_sha256 {
                    let sid = format!("script:{sha}");
                    b.vertex(&sid, "Script", obj(vec![("sha256", json!(sha))]));
                    b.edge(&jid, "has_script", &sid, at);
                }
                if let Some(sha) = &m.undo_script_sha256 {
                    let sid = format!("script:{sha}");
                    b.vertex(&sid, "Script", obj(vec![("sha256", json!(sha))]));
                    b.edge(&mid, "undo_script", &sid, at);
                }
                if let Some(s) = &job.sitting {
                    b.edge(&jid, "in_sitting", &format!("sitting:{}", s.id), at);
                }
                if let Some(old) = &job.supersedes {
                    b.edge(&jid, "supersedes", &format!("job:{old}"), at);
                }
            }
            Event::SittingQueued { at: _, sitting } => {
                b.vertex(&format!("sitting:{}", sitting.id), "Sitting", obj(vec![
                    ("sitting_id", json!(sitting.id)), ("title", json!(sitting.title)), ("asker", json!(sitting.asker)), ("created_at", json!(sitting.created_at)),
                    ("link", json!(sitting_link(&sitting.id))), ("state", json!(snap.sitting_state(&sitting.id).as_str())),
                ]));
            }
            Event::StateSet { at, target, state, by, reason } => {
                let n = state_n.entry(target.clone()).and_modify(|n| *n += 1).or_insert(1);
                let sid = format!("state:{target}:{n}");
                b.vertex(&sid, "State", obj(vec![("state", json!(state.as_str())), ("at", json!(at)), ("by", json!(by)), ("reason", json!(reason)), ("seq", json!(*n))]));
                let owner = if snap.sitting(target).is_some() { format!("sitting:{target}") } else { format!("job:{target}") };
                b.edge(&owner, "has_state", &sid, at);
            }
            Event::RunRecorded { at, run } => {
                let rid = format!("run:{}", run.id);
                b.vertex(&rid, "Run", obj(vec![
                    ("started_at", json!(run.started_at)), ("ended_at", json!(run.ended_at)), ("exit", json!(run.exit)), ("signal", json!(run.signal)), ("spawn_error", json!(run.spawn_error)),
                    ("boundary_used", json!(run.boundary_used.as_str())), ("env_digest", json!(run.env_digest)), ("output_digest", json!(run.output_digest)),
                    ("output_bytes", json!(run.output_bytes)), ("summary", json!(run.summary)), ("ok", json!(run.succeeded())),
                ]));
                b.edge(&format!("job:{}", run.job), "has_run", &rid, at);
                if let Some(a) = &run.approval {
                    b.edge(&rid, "used_approval", &format!("approval:{a}"), at);
                }
            }
            Event::NodeSeen { at: _, node } => {
                // Later facts for the same node overwrite earlier ones (same id).
                let v = serde_json::to_value(node).expect("node serializes");
                b.vertex(&format!("node:{}", node.id), "Node", without_nulls(v));
            }
            Event::ReportRecorded { at, report } => {
                let rid = format!("report:{}", report.run);
                b.vertex(&rid, "ExecutionReport", without_nulls(serde_json::to_value(report).expect("report serializes")));
                b.edge(&rid, "report_of", &format!("run:{}", report.run), at);
                b.edge(&rid, "on_node", &format!("node:{}", report.node), at);
            }
            Event::ApprovalConsumed { at, approval, job, .. } => {
                let aid = format!("approval:{approval}");
                b.vertex(&aid, "Approval", obj(vec![("approval_id", json!(approval)), ("consumed_at", json!(at))]));
                b.edge(&aid, "approved_job", &format!("job:{job}"), at);
            }
            Event::JobPlaced { at, job, node, .. } => {
                // Only the first placement of a job counts (`Snapshot::placement`); a later one adds no edge.
                if snap.placement(job).map_or(false, |(n, _)| n == node.as_str()) {
                    b.edge(&format!("job:{job}"), "placed_on", &format!("node:{node}"), at);
                }
            }
            // The start is this node's bookkeeping for the run list; the Run vertex comes with its end.
            Event::RunStarted { .. } => {}
            // Where a job's script came from and where it went are this node's files; the job and its runs are
            // what the graph shows.
            Event::ScriptImported { .. } | Event::ScriptRetired { .. } => {}
        }
    }
    // Edges may only join vertices in the batch.
    let edges: Vec<Value> = b.e.into_values().filter(|e| b.v.contains_key(e["src_id"].as_str().unwrap_or("")) && b.v.contains_key(e["dst_id"].as_str().unwrap_or(""))).collect();
    json!({ "atomic": true, "apply_edge_types": true, "vertices": b.v.into_values().collect::<Vec<_>>(), "edges": edges })
}

// ---- a tiny HTTP/1.1 client: facto is loopback http, so no TLS and no dependency ------------------------------

fn parse_base(base: &str) -> Result<(String, u16)> {
    let rest = base.strip_prefix("http://").ok_or_else(|| anyhow!("facto url must be http:// (loopback): {base}"))?;
    let hostport = rest.trim_end_matches('/');
    let (host, port) = hostport.rsplit_once(':').map(|(h, p)| (h.to_string(), p.parse::<u16>())).ok_or_else(|| anyhow!("facto url needs a port: {base}"))?;
    Ok((host, port.map_err(|e| anyhow!("bad port in {base}: {e}"))?))
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    while let Some(pos) = b.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(String::from_utf8_lossy(&b[..pos]).split(';').next().unwrap_or("0").trim(), 16).unwrap_or(0);
        if n == 0 || b.len() < pos + 2 + n {
            break;
        }
        out.extend_from_slice(&b[pos + 2..pos + 2 + n]);
        b = &b[(pos + 2 + n + 2).min(b.len())..];
    }
    out
}

pub fn request(base: &str, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String)> {
    let (host, port) = parse_base(base)?;
    let mut s = TcpStream::connect((host.as_str(), port)).with_context(|| format!("facto at {base} is not reachable"))?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    s.set_write_timeout(Some(Duration::from_secs(30)))?;
    let body = body.unwrap_or("");
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    s.write_all(req.as_bytes())?;
    let mut raw = vec![];
    s.read_to_end(&mut raw)?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("facto sent no HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| anyhow!("bad status line {:?}", head.lines().next()))?;
    let mut body = raw[split + 4..].to_vec();
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        body = dechunk(&body);
    }
    Ok((status, String::from_utf8_lossy(&body).to_string()))
}

/// Creates the graph and edge types the first time, then upserts everything. Returns (vertices, edges).
pub fn sync(base: &str, events: &[Event]) -> Result<(usize, usize)> {
    let (st, _) = request(base, "GET", &format!("/v1/graphs/{GRAPH}"), None)?;
    if st == 404 {
        let (st, t) = request(base, "POST", "/v1/graphs", Some(&crate::out::json(&json!({ "id": GRAPH, "name": GRAPH, "metadata": { "source": "praxis", "what": "jobs agents prepare for Bobby, their approvals and runs" } }))?))?;
        if st >= 300 {
            bail!("create graph {GRAPH}: {st} {t}");
        }
        for (label, inverse_label) in EDGE_TYPES {
            let (st, t) = request(base, "POST", &format!("/v1/graphs/{GRAPH}/edge-types"), Some(&crate::out::json(&json!({ "label": label, "inverse_label": inverse_label }))?))?;
            if st >= 300 {
                bail!("edge type {label}: {st} {t}");
            }
        }
    } else if st >= 300 {
        bail!("graph lookup: {st}");
    }
    let p = payload(events);
    let counts = (p["vertices"].as_array().map_or(0, Vec::len), p["edges"].as_array().map_or(0, Vec::len));
    // Every request body goes through the one JSON writer (out::json): lossless, no raw hidden character on the wire.
    let (st, t) = request(base, "POST", &format!("/v1/graphs/{GRAPH}/bulk/upsert"), Some(&crate::out::json(&p)?))?;
    if st >= 300 {
        bail!("bulk upsert: {st} {}", crate::chitin::Shown::cut(&t, 300));
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::tests::job;
    use crate::model::{Boundary, Run, Sitting, State};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    fn sample() -> Vec<Event> {
        let a = job("a00000000001", "2026-11-07T10:00:00Z", Some(("s00000000001", 0)), false);
        let b = job("a00000000002", "2026-11-07T10:00:00Z", Some(("s00000000001", 1)), true);
        let run = Run { id: "r00000000001".into(), job: "a00000000001".into(), name: "job-a00000000001".into(), started_at: "2026-11-07T10:01:00Z".into(), ended_at: "2026-11-07T10:01:05Z".into(), exit: Some(0), signal: None, spawn_error: None, boundary_used: Boundary::None, env_digest: "e".into(), output_digest: "o".into(), output_bytes: 10, approval: Some("ap1".into()), summary: "exit 0; 1 lines of output".into(), dry: false, started_by: None };
        vec![
            Event::SittingQueued { at: "2026-11-07T10:00:00Z".into(), sitting: Sitting { id: "s00000000001".into(), title: "claim".into(), asker: "seat-a".into(), created_at: "2026-11-07T10:00:00Z".into() } },
            Event::JobQueued { at: a.created_at.clone(), job: a },
            Event::JobQueued { at: b.created_at.clone(), job: b },
            Event::ApprovalConsumed { at: "2026-11-07T10:00:59Z".into(), approval: "ap1".into(), job: "a00000000001".into(), intent: None },
            Event::StateSet { at: "2026-11-07T10:01:00Z".into(), target: "a00000000001".into(), state: State::Running, by: "praxis".into(), reason: "run".into() },
            Event::RunRecorded { at: "2026-11-07T10:01:05Z".into(), run },
            Event::StateSet { at: "2026-11-07T10:01:05Z".into(), target: "a00000000001".into(), state: State::Done, by: "praxis".into(), reason: "exit 0".into() },
            Event::StateSet { at: "2026-11-07T10:02:00Z".into(), target: "a00000000002".into(), state: State::AwaitingHands, by: "praxis".into(), reason: "hands".into() },
        ]
    }

    #[test]
    fn each_fact_is_its_own_vertex_and_parents_only_link() {
        let p = payload(&sample());
        let ids: Vec<&str> = p["vertices"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
        for want in ["job:a00000000001", "job:a00000000002", "sitting:s00000000001", "manifest:a00000000001", "state:a00000000001:1", "state:a00000000001:2", "state:a00000000002:1", "run:r00000000001", "approval:ap1"] {
            assert!(ids.contains(&want), "{want} in {ids:?}");
        }
        let sitting = p["vertices"].as_array().unwrap().iter().find(|v| v["id"] == "sitting:s00000000001").unwrap();
        let keys: Vec<&String> = sitting["props"].as_object().unwrap().keys().collect();
        assert!(!keys.iter().any(|k| k.contains("count") || k.contains("steps") || k.contains("total")), "a parent holds no rollups: {keys:?}");
        let edges: Vec<&str> = p["edges"].as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap()).collect();
        for want in ["job:a00000000001>in_sitting>sitting:s00000000001", "job:a00000000002>in_sitting>sitting:s00000000001", "job:a00000000001>has_state>state:a00000000001:2", "job:a00000000001>has_run>run:r00000000001", "run:r00000000001>used_approval>approval:ap1", "approval:ap1>approved_job>job:a00000000001"] {
            assert!(edges.contains(&want), "{want} in {edges:?}");
        }
    }

    #[test]
    fn nodes_and_execution_reports_are_their_own_vertices_linked_to_the_run() {
        use crate::report::{Assessment, ExecutionReport, Node};
        let mut ev = sample();
        ev.push(Event::NodeSeen { at: "2026-11-07T10:00:00Z".into(), node: Node { id: "mbp".into(), os: "macos".into(), os_version: "13".into(), arch: "x86_64".into(), mem_gb: 16, tags: vec!["tag:mac-node".into()], has_gui_session: false, capabilities: vec![], last_seen: "t".into(), online: true, kind: None } });
        let rep = |node: &str| ExecutionReport { run: "r00000000001".into(), node: node.into(), placement_reason: "manual".into(), queue_wait_s: None, start_to_first_output_s: Some(0.1), wall_s: 4.0, cpu_s: None, peak_rss_mb: None, mem_limit_mb: None, mem_pressure_max: None, swap_out_mb: None, disk_free_min_gb: None, thermal_throttled: None, on_battery: None, events_per_s: None, longest_silent_gap_s: 1.0, bytes_in: None, bytes_out: None, transfer_s: None, rtt_ms_p50: None, loss_pct: None, sampled: true, assessment: Assessment::Unknown, assessment_reason: "r".into() };
        ev.push(Event::ReportRecorded { at: "2026-11-07T10:01:06Z".into(), report: rep("mbp") });
        let p = payload(&ev);
        let by = |id: &str| p["vertices"].as_array().unwrap().iter().find(|v| v["id"] == id).cloned();
        assert_eq!(by("node:mbp").unwrap()["props"]["os"], "macos");
        let r = by("report:r00000000001").unwrap();
        assert_eq!((r["props"]["assessment"].clone(), r["props"]["wall_s"].clone()), (serde_json::json!("unknown"), serde_json::json!(4.0)));
        assert!(r["props"].get("cpu_s").is_none(), "unmeasured fields are absent, not null");
        let edges: Vec<&str> = p["edges"].as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap()).collect();
        assert!(edges.contains(&"report:r00000000001>report_of>run:r00000000001") && edges.contains(&"report:r00000000001>on_node>node:mbp"));
        // a report naming a node nobody announced keeps its vertex but gets no dangling edge
        let mut ev2 = sample();
        ev2.push(Event::ReportRecorded { at: "t".into(), report: rep("unannounced") });
        let p2 = payload(&ev2);
        assert!(!p2["edges"].as_array().unwrap().iter().any(|e| e["label"] == "on_node"));
    }

    #[test]
    fn the_projection_carries_the_folded_state_and_is_idempotent() {
        let p = payload(&sample());
        let by = |id: &str| p["vertices"].as_array().unwrap().iter().find(|v| v["id"] == id).unwrap().clone();
        assert_eq!(by("job:a00000000001")["props"]["state"], "done");
        assert_eq!(by("job:a00000000001")["props"]["name"], "job-a00000000001");
        assert_eq!(by("job:a00000000002")["props"]["state"], "awaiting-hands");
        assert_eq!(by("sitting:s00000000001")["props"]["state"], "awaiting-hands");
        assert_eq!(payload(&sample()), p, "same journal, same payload");
    }

    #[test]
    fn edges_never_dangle() {
        let ev: Vec<Event> = sample().into_iter().filter(|e| !matches!(e, Event::SittingQueued { .. })).collect();
        let p = payload(&ev);
        assert!(!p["edges"].as_array().unwrap().iter().any(|e| e["label"] == "in_sitting"), "no edge to a vertex that is not in the batch");
    }

    #[test]
    fn sync_creates_the_graph_once_and_upserts_over_http() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<(String, String, usize)>>> = Arc::default();
        let s2 = seen.clone();
        let t = std::thread::spawn(move || {
            for i in 0..3 + EDGE_TYPES.len() {
                let (mut c, _) = l.accept().unwrap();
                let mut buf = vec![0u8; 1 << 20];
                let mut n = 0;
                let (mut head_end, mut want) = (None, 0usize);
                loop {
                    let k = c.read(&mut buf[n..]).unwrap();
                    n += k;
                    if head_end.is_none() {
                        if let Some(p) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                            head_end = Some(p + 4);
                            let h = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                            want = h.split("content-length: ").nth(1).and_then(|r| r.split("\r\n").next()).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                        }
                    }
                    if k == 0 || head_end.map_or(false, |h| n >= h + want) {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = text.lines().next().unwrap().to_string();
                let (m, path) = (line.split(' ').next().unwrap().to_string(), line.split(' ').nth(1).unwrap().to_string());
                s2.lock().unwrap().push((m.clone(), path.clone(), n));
                let code = if i == 0 { "404 Not Found" } else { "200 OK" };
                write!(c, "HTTP/1.1 {code}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").unwrap();
            }
        });
        let (v, e) = sync(&format!("http://127.0.0.1:{port}"), &sample()).unwrap();
        t.join().unwrap();
        assert!(v > 8 && e > 6);
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].0.as_str(), "GET");
        assert_eq!(seen[1], ("POST".into(), "/v1/graphs".into(), seen[1].2));
        assert!(seen.iter().filter(|s| s.1.ends_with("/edge-types")).count() == EDGE_TYPES.len());
        assert!(seen.last().unwrap().1 == "/v1/graphs/praxis/bulk/upsert", "{:?}", seen.last());
    }

    #[test]
    fn an_unreachable_facto_is_an_error_that_says_so_not_a_lost_job() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let err = sync(&format!("http://127.0.0.1:{port}"), &sample()).unwrap_err().to_string();
        assert!(err.contains("not reachable"), "{err}");
        assert!(parse_base("https://x:1").is_err());
    }

    #[test]
    fn dechunks() {
        assert_eq!(dechunk(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"), b"hello world");
    }
}
