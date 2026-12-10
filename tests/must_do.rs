//! Acceptance checks for what Praxis must be able to do (requirements/must-do.json, from Bobby's list of
//! 2026-12-10). Each item says one of three things, and this test holds every claim to evidence:
//! - `now`: Praxis does it. It names at least one test, and each named test must exist in this tree.
//! - `pr`: an open pull request adds it, linked in `pr`.
//! - `missing`: not done. `gap` says what is missing; any tests named show the part that exists.
//! An item moves to `now` only by naming the tests that show it, so the file cannot claim more than the code does.
use serde_json::Value;
use std::fs;
use std::path::Path;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn requirements() -> Value {
    serde_json::from_str(&fs::read_to_string(root().join("requirements/must-do.json")).unwrap()).expect("must-do.json is JSON")
}

/// Every Rust source in src/ and tests/, to look test names up in.
fn sources() -> String {
    let mut all = String::new();
    for dir in ["src", "tests"] {
        for e in fs::read_dir(root().join(dir)).unwrap() {
            let p = e.unwrap().path();
            if p.extension().map_or(false, |x| x == "rs") {
                all.push_str(&fs::read_to_string(&p).unwrap());
            }
        }
    }
    all
}

fn has_test(src: &str, name: &str) -> bool {
    src.match_indices(&format!("fn {name}(")).any(|(i, _)| i == 0 || !src.as_bytes()[i - 1].is_ascii_alphanumeric() && src.as_bytes()[i - 1] != b'_')
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

#[test]
fn every_item_of_the_list_is_here_once_in_order() {
    let r = requirements();
    let items = r["items"].as_array().expect("items");
    assert_eq!(items.len(), 20, "Bobby's list has 19 items, plus item 20, the follow-up of item 7");
    for (n, it) in items.iter().enumerate() {
        assert_eq!(it["id"].as_u64(), Some(n as u64 + 1), "item ids run 1..20 in order");
        assert!(!text(&it["must"]).trim().is_empty(), "item {} says what Praxis must do", n + 1);
        assert!(["names", "starting", "records", "in-job", "moving"].contains(&text(&it["area"])), "item {} has a known area", n + 1);
    }
}

#[test]
fn every_status_is_backed_by_evidence() {
    let src = sources();
    for it in requirements()["items"].as_array().unwrap() {
        let id = &it["id"];
        let tests: Vec<&str> = it["tests"].as_array().map(|a| a.iter().map(text).collect()).unwrap_or_default();
        for t in &tests {
            assert!(has_test(&src, t), "item {id} names test {t}, which is not in this tree");
        }
        match text(&it["status"]) {
            "now" => assert!(!tests.is_empty(), "item {id} is `now` but names no test that shows it"),
            "pr" => assert!(text(&it["pr"]).starts_with("https://github.com/bdelanghe/praxis/pull/"), "item {id} is `pr` but links no Praxis pull request"),
            "missing" => assert!(!text(&it["gap"]).trim().is_empty(), "item {id} is `missing` but does not say what is missing"),
            other => panic!("item {id} has status {other:?}; one of now, pr, missing"),
        }
    }
}

#[test]
fn the_list_keeps_its_source_and_finish_line() {
    let r = requirements();
    assert!(text(&r["source"]).ends_with("PRAXIS-must-do-2026-12-10.md"));
    assert!(text(&r["done_when"]).contains("start-run.sh"), "done means nobody needs the runner");
}

#[test]
fn the_test_lookup_is_exact() {
    let src = "fn a_b() {}\nfn xa() {}";
    assert!(has_test(src, "a_b"));
    assert!(!has_test(src, "a"), "a prefix of a longer name does not count");
    assert!(!has_test(src, "b"), "a suffix of a longer name does not count");
}
