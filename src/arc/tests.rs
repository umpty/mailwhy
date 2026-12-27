use super::*;
use crate::dns::Failure;
use crate::dns::recorded::Recorded;
use crate::message::Message;

const SEALED: &str = include_str!("../../tests/messages/sealed.eml");
const NAMES: &str = include_str!("../../tests/messages/names.dns");

fn run_with(file: &str, names: &str) -> Checked {
    let message = Message::parse(file.as_bytes()).unwrap();
    let hashed = Hashed::new(&message, &message.body);
    let dns = Recorded::parse(names.as_bytes()).unwrap();
    check(&hashed, Timestamp::UNIX_EPOCH, &dns)
}

fn problem(from: &str, to: &str) -> Option<Problem> {
    assert!(SEALED.contains(from), "{from}");
    let checked = run_with(&SEALED.replacen(from, to, 1), NAMES);
    assert_eq!(checked.outcome, Outcome::Fail, "{to}");
    checked.problem
}

#[test]
fn proves_a_chain_of_two() {
    let checked = run_with(SEALED, NAMES);
    assert_eq!((checked.outcome, checked.problem), (Outcome::Pass, None));
    assert_eq!(checked.sealers, ["list.example", "second.example"]);
    assert!(checked.first.contains(&("dkim", "pass".into())));
    let nothing = run_with("From: a@b.example\n\n", NAMES);
    assert_eq!((nothing.outcome, nothing.sealers.len()), (Outcome::None, 0));
}

#[test]
fn notices_a_change_in_every_part() {
    let malformed = |tag: &str| Reason::Malformed(tag.into());
    for (from, to, expected) in [
        ("Hello", "Hallo", Problem::Message(2, Reason::BodyChanged)),
        (
            "Your order",
            "My order",
            Problem::Message(2, Reason::FieldsChanged),
        ),
        // The results of the first server are covered by both seals.
        (
            "arc=none;\n spf=pass",
            "arc=none;\n spf=fail",
            Problem::Seal(2, Reason::FieldsChanged),
        ),
        ("cv=pass", "cv=fail", Problem::AlreadyBroken(2)),
        ("cv=pass", "cv=none", Problem::Chain),
        ("cv=none", "cv=pass", Problem::Chain),
        ("i=2; cv", "i=3; cv", Problem::Chain),
        ("i=2; cv", "i=1; cv", Problem::Chain),
        ("i=2; cv", "i=0; cv", Problem::Chain),
        ("i=2; cv", "i=51; cv", Problem::Chain),
        ("i=2; cv", "i=x; cv", Problem::Chain),
        ("ARC-Message-Signature: i=1", "X-Other: i=1", Problem::Chain),
        (
            "cv=pass;",
            "cv=pass; h=from;",
            Problem::Seal(2, malformed("h")),
        ),
        (
            "cv=pass; a=rsa-sha256",
            "cv=pass; a=rsa-sha1",
            Problem::Seal(2, malformed("a")),
        ),
        (
            "d=second.example; s=a1;\n t",
            "s=a1;\n t",
            Problem::Seal(2, malformed("d")),
        ),
        (
            "h=from : to",
            "h=arc-seal : from : to",
            Problem::Message(2, malformed("h")),
        ),
    ] {
        assert_eq!(problem(from, to), Some(expected), "{to}");
    }
}

#[test]
fn needs_every_key() {
    let without = |record: &str| {
        let kept: Vec<&str> = NAMES
            .lines()
            .filter(|line| !line.starts_with("a1._domainkey.list.example"))
            .collect();
        kept.join("\n") + "\n" + record
    };
    let checked = run_with(SEALED, &without(""));
    assert_eq!(checked.outcome, Outcome::Fail);
    assert_eq!(checked.problem, Some(Problem::Seal(1, Reason::NoKey(None))));
    let checked = run_with(SEALED, &without("a1._domainkey.list.example TXT !timeout"));
    assert_eq!(checked.outcome, Outcome::Unknown);
    assert_eq!(
        checked.problem,
        Some(Problem::Seal(1, Reason::Dns(Failure::Silence)))
    );
}
