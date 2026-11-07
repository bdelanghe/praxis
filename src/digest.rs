//! sha256 and canonical JSON.
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Canonical JSON: compact, object keys sorted. serde_json's `Map` is a BTreeMap unless the
/// `preserve_order` feature is on, so a `Value` serializes with sorted keys; `key_order_is_sorted`
/// below fails if some dependency ever turns that feature on.
pub fn canonical(v: &Value) -> String {
    serde_json::to_string(v).expect("a Value always serializes")
}

pub fn canonical_digest(v: &Value) -> String {
    sha256_hex(canonical(v).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn known_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn key_order_is_sorted() {
        let a = json!({"b": 1, "a": {"d": 2, "c": [3, {"z": 1, "y": 2}]}});
        assert_eq!(canonical(&a), r#"{"a":{"c":[3,{"y":2,"z":1}],"d":2},"b":1}"#);
        let b: Value = serde_json::from_str(r#"{"a":{"c":[3,{"z":1,"y":2}],"d":2},"b":1}"#).unwrap();
        assert_eq!(canonical_digest(&a), canonical_digest(&b));
    }
}
