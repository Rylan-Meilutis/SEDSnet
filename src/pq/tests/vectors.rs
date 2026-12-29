//! Reader for the `key = hex` block files in `src/pq/vectors/`.

use std::collections::BTreeMap;

pub(super) struct Case(BTreeMap<String, String>);

// Accessors used by the feature-gated scheme tests.
#[allow(dead_code)]
impl Case {
    pub(super) fn get(&self, key: &str) -> &str {
        self.0
            .get(key)
            .unwrap_or_else(|| panic!("vector field {key} missing"))
    }

    pub(super) fn bytes(&self, key: &str) -> Vec<u8> {
        super::hex(self.get(key))
    }

    pub(super) fn flag(&self, key: &str) -> bool {
        self.get(key) == "1"
    }

    pub(super) fn id(&self) -> &str {
        self.0.get("tcId").map(String::as_str).unwrap_or("?")
    }
}

pub(super) fn parse(text: &str) -> Vec<Case> {
    let mut cases = Vec::new();
    let mut current = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !current.is_empty() {
                cases.push(Case(std::mem::take(&mut current)));
            }
            continue;
        }
        let (key, value) = line.split_once('=').expect("key = value");
        current.insert(key.trim().to_string(), value.trim().to_string());
    }
    if !current.is_empty() {
        cases.push(Case(current));
    }
    cases
}

#[test]
fn reader_splits_blocks_and_skips_comments() {
    let cases = parse("# c\n\na = 01\nb =\n\nc = ff\n");
    assert_eq!(cases.len(), 2);
    assert_eq!(cases[0].bytes("a"), [1]);
    assert!(cases[0].bytes("b").is_empty());
    assert_eq!(cases[1].bytes("c"), [0xff]);
}
