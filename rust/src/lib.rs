//! Argus secrets-scan — entropy + known-pattern detection.
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

fn known_rules() -> &'static Vec<(&'static str, Regex)> {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    R.get_or_init(|| vec![
        ("AWS_ACCESS_KEY", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
        ("GITHUB_TOKEN", Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b").unwrap()),
        ("SLACK_TOKEN", Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap()),
        ("GOOGLE_API_KEY", Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap()),
        ("PRIVATE_KEY_BLOCK", Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----").unwrap()),
        ("JWT", Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap()),
        ("STRIPE_KEY", Regex::new(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b").unwrap()),
        ("BEARER_AUTH", Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*").unwrap()),
    ])
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in s.chars() { *freq.entry(c).or_insert(0) += 1; }
    let len = s.chars().count() as f64;
    let mut ent = 0.0;
    for &count in freq.values() {
        let p = count as f64 / len;
        ent -= p * p.log2();
    }
    ent
}

pub fn scan(text: &str) -> Vec<&'static str> {
    known_rules().iter().filter(|(_, re)| re.is_match(text)).map(|(id, _)| *id).collect()
}
