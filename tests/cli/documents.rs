use mailwhy::report::{json, text};
use serde_json::Value;

use super::explain::cases;

const README: &str = include_str!("../../README.md");
const JSON: &str = include_str!("../../docs/json.md");

fn names(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                found.push(name.clone());
                // The names in here are the methods that a receiver wrote down.
                if name != "results" {
                    names(value, found);
                }
            }
        }
        Value::Array(values) => values.iter().for_each(|value| names(value, found)),
        _ => {}
    }
}

#[test]
fn the_readme_shows_what_the_program_shows() {
    let (_, case) = cases()
        .into_iter()
        .find(|(name, _)| *name == "two_spf_records")
        .unwrap();
    assert!(README.contains(&text::render(&case.report())));
}

#[test]
fn every_field_and_every_cause_is_documented() {
    for (name, case) in cases() {
        let value: Value = serde_json::from_str(&json::render(&case.report())).unwrap();
        let mut found = Vec::new();
        names(&value, &mut found);
        found.extend(value["cause"].as_str().map(ToOwned::to_owned));
        for field in found {
            assert!(JSON.contains(&format!("`{field}`")), "{name}: {field}");
        }
    }
}
