use super::*;
use crate::dns::recorded::Recorded;

fn run_by(rules: Rules, zone: &str, author: &str, proven: &[(By, &str)]) -> Checked {
    let dns = Recorded::parse(format!("* !nxdomain\n{zone}").as_bytes()).unwrap();
    let proven: Vec<Proven> = proven
        .iter()
        .map(|&(by, domain)| Proven {
            by,
            domain: domain.to_owned(),
        })
        .collect();
    check(author, &proven, rules, &dns)
}

fn run(zone: &str, author: &str, proven: &[(By, &str)]) -> Checked {
    run_by(Rules::Walk, zone, author, proven)
}

fn policy(zone: &str, author: &str) -> Option<Policy> {
    run(zone, author, &[]).found.and_then(|found| found.policy)
}

const RECORD: &str = "_dmarc.a.example TXT v=DMARC1; p=reject";

#[test]
fn compares_domains() {
    for (proven, outcome) in [
        (&[(By::Dkim, "a.example")][..], Outcome::Pass),
        (&[(By::Spf, "mail.a.example")], Outcome::Pass),
        (
            &[(By::Dkim, "b.example"), (By::Spf, "x.a.example")],
            Outcome::Pass,
        ),
        (&[(By::Dkim, "b.example")], Outcome::Fail),
        (&[(By::Dkim, "nota.example")], Outcome::Fail),
        (&[], Outcome::Fail),
    ] {
        assert_eq!(
            run(RECORD, "a.example", proven).outcome,
            outcome,
            "{proven:?}"
        );
        assert_eq!(
            run(RECORD, "news.a.example", proven).outcome,
            outcome,
            "{proven:?}"
        );
    }
}

#[test]
fn a_record_can_ask_for_exactly_the_same() {
    let zone = format!("{RECORD}; adkim=S; aspf=r");
    assert_eq!(
        run(&zone, "a.example", &[(By::Dkim, "x.a.example")]).outcome,
        Outcome::Fail
    );
    assert_eq!(
        run(&zone, "a.example", &[(By::Spf, "x.a.example")]).outcome,
        Outcome::Pass
    );
    assert_eq!(
        run(&zone, "a.example", &[(By::Dkim, "a.example")]).outcome,
        Outcome::Pass
    );
}

#[test]
fn nothing_applies_without_a_record() {
    let checked = run("", "a.example", &[(By::Dkim, "a.example")]);
    assert_eq!((checked.outcome, checked.aligned.len()), (Outcome::None, 1));
    for text in [
        "v=dmarc1; p=none",
        " v=DMARC1; p=none",
        "p=none; v=DMARC1",
        "v=DMARC1 p=none",
        "v=DMARC10",
    ] {
        assert_eq!(
            run(
                &format!("_dmarc.a.example TXT \"{text}\""),
                "a.example",
                &[]
            )
            .found,
            None,
            "{text}"
        );
    }
    let two = format!("{RECORD}\n_dmarc.a.example TXT v=DMARC1; p=none");
    let checked = run(&two, "a.example", &[]);
    assert_eq!(
        (checked.found, checked.several),
        (None, vec!["a.example".to_owned()])
    );
}

#[test]
fn chooses_the_policy() {
    let zone = "_dmarc.a.example TXT v=DMARC1; p=none; sp=quarantine; np=reject\n\
                there.a.example TXT x\nthere.a.example A !nodata";
    assert_eq!(policy(zone, "a.example"), Some(Policy::None));
    assert_eq!(policy(zone, "there.a.example"), Some(Policy::Quarantine));
    assert_eq!(policy(zone, "gone.a.example"), Some(Policy::Reject));
    assert_eq!(policy(RECORD, "gone.a.example"), Some(Policy::Reject));
    let wrong = "_dmarc.a.example TXT v=DMARC1; p=block";
    assert_eq!(policy(wrong, "a.example"), None);
    assert_eq!(
        run(wrong, "a.example", &[(By::Dkim, "a.example")]).outcome,
        Outcome::None
    );
    assert_eq!(
        policy(&format!("{wrong}; rua=mailto:r@a.example"), "a.example"),
        Some(Policy::None)
    );
    assert_eq!(
        policy(
            "_dmarc.a.example TXT v=DMARC1; rua=mailto:r@a.example",
            "a.example"
        ),
        Some(Policy::None)
    );
    assert_eq!(policy("_dmarc.a.example TXT v=DMARC1", "a.example"), None);
    let capitals = "_dmarc.a.example TXT v=DMARC1; p=REJECT; ADKIM=s";
    let checked = run(capitals, "a.example", &[(By::Dkim, "x.a.example")]);
    assert_eq!(checked.outcome, Outcome::Pass);
    assert_eq!(policy(capitals, "a.example"), Some(Policy::Reject));
    assert_eq!(
        policy("_dmarc.a.example TXT v=DMARC1; P=reject", "a.example"),
        None
    );
}

/// The names of RFC 9989, 4.10.
#[test]
fn asks_eight_times_at_most() {
    let author = "a.b.c.d.e.f.g.h.i.j.mail.example.com";
    let names = [
        "a.b.c.d.e.f.g.h.i.j.mail.example.com",
        "g.h.i.j.mail.example.com",
        "h.i.j.mail.example.com",
        "i.j.mail.example.com",
        "j.mail.example.com",
        "mail.example.com",
        "example.com",
        "com",
    ];
    let zone: Vec<String> = names
        .iter()
        .map(|name| format!("_dmarc.{name} TXT !nodata"))
        .collect();
    let dns = Recorded::parse(zone.join("\n").as_bytes()).unwrap();
    assert_eq!(check(author, &[], Rules::Walk, &dns).failure, None);
}

/// The three examples of RFC 9989, 4.10.2.
#[test]
fn finds_the_organization() {
    let organization = |zone: &str| run(zone, "a.mail.example.com", &[]).organization;
    let both =
        "_dmarc.mail.example.com TXT v=DMARC1; p=none\n_dmarc.example.com TXT v=DMARC1; p=none";
    assert_eq!(organization(both), "example.com");
    let ends = both.replacen("p=none", "p=none; psd=n", 1);
    assert_eq!(organization(&ends), "mail.example.com");
    assert_eq!(
        organization("_dmarc.com TXT v=DMARC1; p=reject; psd=y"),
        "example.com"
    );
    assert_eq!(
        policy(
            "_dmarc.com TXT v=DMARC1; p=reject; psd=y",
            "a.mail.example.com"
        ),
        Some(Policy::Reject)
    );
    assert_eq!(organization(""), "a.mail.example.com");
}

#[test]
fn the_older_rules_use_the_list() {
    let zone = "_dmarc.news.a.co.uk TXT v=DMARC1; p=none";
    let proven = [(By::Spf, "a.co.uk")];
    assert_eq!(run(zone, "news.a.co.uk", &proven).outcome, Outcome::Fail);
    assert_eq!(
        run_by(Rules::List, zone, "news.a.co.uk", &proven).outcome,
        Outcome::Pass
    );
    let parent = "_dmarc.a.co.uk TXT v=DMARC1; p=none; sp=reject";
    let checked = run_by(Rules::List, parent, "news.a.co.uk", &[]);
    assert_eq!(checked.found.unwrap().policy, Some(Policy::Reject));
}

#[test]
fn does_not_guess_after_a_failure() {
    let checked = run(
        "_dmarc.a.example TXT !timeout",
        "a.example",
        &[(By::Dkim, "a.example")],
    );
    assert_eq!(checked.outcome, Outcome::Unknown);
    let zone = format!("{RECORD}\n_dmarc.b.example TXT !timeout");
    assert_eq!(
        run(&zone, "a.example", &[(By::Dkim, "b.example")]).outcome,
        Outcome::Unknown
    );
    let both = [(By::Dkim, "b.example"), (By::Spf, "a.example")];
    let checked = run(&zone, "a.example", &both);
    assert_eq!((checked.outcome, checked.failure), (Outcome::Pass, None));
}
