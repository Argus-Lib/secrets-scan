use argus_secrets_scan::{scan, shannon_entropy};
use serde_json::Value;
#[test]
fn vectors() {
    let raw = std::fs::read_to_string("../spec/vectors/secrets-v1.json").unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    for c in v["cases"].as_array().unwrap() {
        let found = scan(c["text"].as_str().unwrap());
        for want in c["expect"].as_array().unwrap() {
            assert!(found.contains(&want.as_str().unwrap()), "{} missing {}", c["name"], want);
        }
        if c["expect"].as_array().unwrap().is_empty() { assert!(found.is_empty(), "{} false positive", c["name"]); }
    }
    for e in v["entropy"].as_array().unwrap() {
        let got = shannon_entropy(e["text"].as_str().unwrap());
        let want = e["entropy"].as_f64().unwrap();
        assert!((got - want).abs() < 0.001, "entropy {}", e["text"]);
    }
}
