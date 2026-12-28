use std::net::IpAddr;

use jiff::Timestamp;

use super::*;
use crate::dmarc;
use crate::dns::Failure;

fn reasons() -> Vec<Reason> {
    let text = || "text".to_owned();
    let unusable = [
        Unusable::Revoked,
        Unusable::NoKey,
        Unusable::Tags(text()),
        Unusable::Version,
        Unusable::Type(text()),
        Unusable::Encoding,
        Unusable::CutOff(1, 2),
        Unusable::Structure,
    ];
    let mut reasons = vec![
        Reason::Malformed(text()),
        Reason::Algorithm("rsa-sha1".into()),
        Reason::FromNotSigned,
        Reason::Identity,
        Reason::Expired(None),
        Reason::Expired(Some(Timestamp::UNIX_EPOCH)),
        Reason::BodyChanged,
        Reason::BodyMismatch,
        Reason::BodyMissing,
        Reason::BodyCut,
        Reason::NoKey(None),
        Reason::NoKey(Some("s.provider.example".into())),
        Reason::SeveralKeys(vec![text(), text()]),
        Reason::Restricted("s"),
        Reason::OtherAlgorithm,
        Reason::TooShort(512),
        Reason::TooLong(16384),
        Reason::WrongKey,
        Reason::FieldsChanged,
        Reason::KeyOrFields,
        Reason::Dns(Failure::Silence),
    ];
    reasons.extend(unusable.map(Reason::Unusable));
    reasons
}

fn problems(domain: &str) -> Vec<Problem> {
    let domain = || domain.to_owned();
    let name = || "b.example".to_owned();
    vec![
        Problem::SeveralRecords {
            domain: domain(),
            records: vec![name(), name()],
        },
        Problem::Syntax {
            domain: domain(),
            term: "x:y".into(),
        },
        Problem::TooManyLookups,
        Problem::TooManyVoids,
        Problem::TooManyHosts { name: name() },
        Problem::NoRecord {
            domain: domain(),
            target: name(),
        },
        Problem::Private { domain: domain() },
        Problem::Nameless { domain: domain() },
        Problem::Dns {
            name: domain(),
            failure: Failure::Refused("ServFail".into()),
        },
    ]
}

fn notes() -> Vec<Note> {
    let client: IpAddr = "192.0.2.1".parse().unwrap();
    let domain = || "a.example".to_owned();
    vec![
        Note::Old(9),
        Note::NoArrival,
        Note::Recorded,
        Note::UncertainClient(Vec::new(), false, false),
        Note::UncertainClient(Vec::new(), true, true),
        Note::UncertainClient(vec![client], false, false),
        Note::UncertainClient(vec![client; 6], true, false),
        Note::NotTheWholeStory,
        Note::MoreSignatures(3),
        Note::LaterSignatures,
        Note::SaidOtherwise("spf", "fail".into(), "pass"),
        Note::OlderRules(dmarc::Outcome::Pass),
        Note::Unsigned(domain(), 0),
        Note::Unsigned(domain(), 7),
        Note::TestKey(domain()),
        Note::NoHostName(client),
        Note::HostNameOneWay(client, domain()),
        Note::HostNameUnknown(client),
        Note::NotBelieved,
        Note::SeveralPolicies(domain()),
        Note::UnusablePolicy(domain()),
    ]
}

#[test]
fn says_everything_in_words() {
    let mut lines: Vec<String> = Vec::new();
    lines.push("reasons".into());
    lines.extend(reasons().iter().map(reason_text));
    lines.push("\nproblems of the record".into());
    lines.extend(
        problems("a.example")
            .iter()
            .map(|problem| problem_text(problem, "a.example")),
    );
    lines.push("\nproblems of another record".into());
    lines.extend(
        problems("c.example")
            .iter()
            .map(|problem| problem_text(problem, "a.example")),
    );
    lines.push("\nnotes".into());
    lines.extend(notes().iter().map(note_text));
    lines.push("\nmissing".into());
    let missing = [Missing::Client, Missing::Envelope, Missing::Helo];
    lines.extend(missing.map(|one| missing_text(one).to_owned()));
    lines.push("\nseals".into());
    let seals = [
        arc::Problem::Chain,
        arc::Problem::AlreadyBroken(2),
        arc::Problem::Message(2, Reason::BodyChanged),
        arc::Problem::Seal(1, Reason::WrongKey),
    ];
    lines.extend(seals.iter().map(arc_problem));
    insta::assert_snapshot!(lines.join("\n"));
}

#[test]
fn shortens_what_others_wrote() {
    let long = reason_text(&Reason::Malformed("\u{fc}".repeat(5000)));
    assert!(long.chars().count() < 120 && long.ends_with("..."));
}

#[test]
fn a_long_list_says_how_much_is_missing() {
    let terms = (0..40)
        .map(|number| (format!("a:h{number}.example"), 1))
        .collect();
    let lines = cost_lines(&Cost {
        lookups: 40,
        terms,
        problem: None,
        gone: Vec::new(),
    });
    assert_eq!(lines.len(), 32);
    assert!(lines[31].contains("10 terms more"));
}
