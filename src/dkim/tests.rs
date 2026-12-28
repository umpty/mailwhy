use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::change::{FieldChange, added_lines, of_fields};
use super::*;
use crate::dns::recorded::Recorded;

fn pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
}

/// The key that belongs to `sign`, as it is published.
pub fn key_record() -> String {
    format!(
        "v=DKIM1; k=ed25519; p={}",
        STANDARD.encode(pair().public_key())
    )
}

/// Puts a right signature in front of a message with line ends of one byte.
pub fn sign(message: &str, tags: &str) -> String {
    let parsed = Message::parse(message.as_bytes()).unwrap();
    let form = |text: &str| {
        if text == "relaxed" {
            Form::Relaxed
        } else {
            Form::Simple
        }
    };
    let read = Tags::parse(tags).unwrap();
    let (_, body_form) = read
        .get("c")
        .unwrap_or("simple/simple")
        .split_once('/')
        .unwrap();
    let limit = read.get("l").map(|length| length.parse().unwrap());
    let (hash, _) = canonical::body(&parsed.body, form(body_form), &[limit]);
    let start = format!(
        "DKIM-Signature: v=1; a=ed25519-sha256; {tags}; bh={}; b=",
        STANDARD.encode(hash[0].as_ref())
    );
    let own = Message::parse(format!("{start}AAAA\nFrom: x\n").as_bytes()).unwrap();
    let signature = Signature::parse(&own.fields[0].text(), Source::Dkim).unwrap();
    let text = signed_text(parsed.fields.iter(), &signature, &own.fields[0]);
    let signed = pair().sign(digest(&SHA256, &text).as_ref());
    format!("{start}{}\n{message}", STANDARD.encode(signed.as_ref()))
}

const PLAIN: &str = "From: a@a.example\nTo: b@b.example\nSubject: An  order\n\nHello\n\nbye\n";
const TAGS: &str = "d=a.example; s=s; c=relaxed/relaxed; h=from:to:subject";

fn run_with(file: &str, record: &str) -> Checked {
    let zone = format!("* !nxdomain\ns._domainkey.a.example TXT {record}\n");
    let dns = Recorded::parse(zone.as_bytes()).unwrap();
    let message = Message::parse(file.as_bytes()).unwrap();
    let hashed = Hashed::new(&message, &message.body);
    let at = Timestamp::from_second(1_764_583_200).unwrap();
    check(&hashed, at, &dns).remove(0)
}

fn reason(file: &str) -> Option<Reason> {
    run_with(file, &key_record()).reason
}

#[test]
fn proves_a_message_in_every_form() {
    for forms in [
        "simple/simple",
        "simple/relaxed",
        "relaxed/simple",
        "relaxed/relaxed",
    ] {
        for message in [
            PLAIN,
            "From: a@a.example\n\n",
            "From: a@a.example\nTo: x\n\n\n\n",
            "From: a@a.example\n\nend",
        ] {
            let signed = sign(
                message,
                &format!("d=a.example; s=s; c={forms}; h=from:to:to:date"),
            );
            assert_eq!(reason(&signed), None, "{forms} {message:?}");
        }
    }
}

#[test]
fn a_relaxed_signature_survives_white_space() {
    let signed = sign(PLAIN, TAGS);
    let changed = signed
        .replace("Subject: An  order", "SUBJECT:An\n   order  ")
        .replace("Hello\n", "Hello \t\n")
        + "\n\n";
    assert_eq!(reason(&changed), None);
    let simple = sign(
        PLAIN,
        "d=a.example; s=s; c=simple/simple; h=from:to:subject",
    );
    assert_eq!(
        reason(&simple.replace("Hello\n", "Hello \n")),
        Some(Reason::BodyChanged)
    );
    assert_eq!(
        reason(&simple.replace("An  order", "An order")),
        Some(Reason::KeyOrFields)
    );
}

#[test]
fn notices_every_change() {
    let signed = sign(PLAIN, TAGS);
    assert_eq!(
        reason(&signed.replace("Hello", "Hallo")),
        Some(Reason::BodyChanged)
    );
    assert_eq!(
        reason(&format!("{signed}footer\n")),
        Some(Reason::BodyChanged)
    );
    assert_eq!(
        reason(&signed.replace("a@a.example", "c@a.example")),
        Some(Reason::KeyOrFields)
    );
    assert_eq!(
        reason(&signed.replace("\n\nHello\n\nbye", "")),
        Some(Reason::BodyMissing)
    );
    // The lowest of two equal fields is the one that was signed.
    assert_eq!(reason(&format!("To: c@c.example\n{signed}")), None);
    let below = signed.replace("\n\nHello", "\nTo: c@c.example\n\nHello");
    assert_eq!(reason(&below), Some(Reason::KeyOrFields));
}

#[test]
fn a_length_leaves_the_end_open() {
    let tags = "d=a.example; s=s; c=simple/simple; h=from; l=7";
    let signed = sign(PLAIN, tags);
    let checked = run_with(&format!("{signed}more\n"), &key_record());
    assert_eq!(
        (checked.outcome, checked.unsigned),
        (Outcome::Pass, Some(13))
    );
    let short = signed.replace("Hello\n\nbye\n", "Hell\n");
    assert_eq!(reason(&short), Some(Reason::BodyCut));
}

#[test]
fn looks_at_the_key() {
    let signed = sign(PLAIN, &format!("{TAGS}; i=x@sub.a.example"));
    let key = key_record();
    let found = |record: &str| run_with(&signed, record).reason;
    let unusable = |unusable| Some(Reason::Unusable(unusable));
    assert_eq!(found(&key), None);
    assert_eq!(found("!nxdomain"), Some(Reason::NoKey(None)));
    let alias = "!nodata\ns._domainkey.a.example CNAME s.provider.example.";
    assert_eq!(
        found(alias),
        Some(Reason::NoKey(Some("s.provider.example".into())))
    );
    assert_eq!(found("!timeout"), Some(Reason::Dns(Failure::Silence)));
    assert_eq!(run_with(&signed, "!timeout").outcome, Outcome::Unknown);
    assert_eq!(found("v=DKIM1; k=ed25519; p="), unusable(Unusable::Revoked));
    assert_eq!(found("v=DKIM1; k=ed25519"), unusable(Unusable::NoKey));
    assert_eq!(found("v=spf1 -all"), unusable(Unusable::Version));
    assert_eq!(found("v=DKIM1 p"), unusable(Unusable::Version));
    assert_eq!(found("words"), unusable(Unusable::Tags("words".into())));
    assert_eq!(
        found("v=DKIM1; k=dsa; p=AAAA"),
        unusable(Unusable::Type("dsa".into()))
    );
    assert_eq!(
        found("v=DKIM1; k=ed25519; p=AAAA"),
        unusable(Unusable::Structure)
    );
    assert_eq!(
        found("v=DKIM1; k=ed25519; p=*"),
        unusable(Unusable::Encoding)
    );
    assert_eq!(found(&format!("{key}; t=s")), Some(Reason::Restricted("t")));
    assert_eq!(
        found(&format!("{key}; h=sha1")),
        Some(Reason::Restricted("h"))
    );
    assert_eq!(
        found(&format!("{key}; s=tlsrpt")),
        Some(Reason::Restricted("s"))
    );
    assert_eq!(found(&format!("{key}; h=sha1:sha256; s=*")), None);
    assert!(run_with(&signed, &format!("{key}; t=y")).testing);
    let two = format!("{key}\ns._domainkey.a.example TXT other");
    assert!(matches!(found(&two), Some(Reason::SeveralKeys(records)) if records.len() == 2));
}

#[test]
fn refuses_what_the_standard_refuses() {
    let signed = sign(PLAIN, &format!("{TAGS}; t=1764000000; x=1764600000"));
    assert_eq!(reason(&signed), None);
    let malformed = |tag: &str| Some(Reason::Malformed(tag.to_owned()));
    for (from, to, expected) in [
        ("v=1", "v=2", malformed("v")),
        ("d=a.example", "d=", malformed("d")),
        ("d=a.example", "d=\u{1b}[2J", malformed("d")),
        ("s=s;", "s=a b;", malformed("s")),
        (
            "a=ed25519-sha256",
            "a=rsa-sha1",
            Some(Reason::Algorithm("rsa-sha1".into())),
        ),
        ("c=relaxed/relaxed", "c=other", malformed("c")),
        ("bh=", "bh=*", malformed("bh")),
        ("; b=", "; b=*", malformed("b")),
        ("h=from:", "h=", Some(Reason::FromNotSigned)),
        ("h=from:", "h=from::", malformed("h")),
        ("h=from:", "q=dns/other; h=from:", malformed("q")),
        ("h=from:", "i=nobody; h=from:", malformed("i")),
        ("h=from:", "i=@b.example; h=from:", Some(Reason::Identity)),
        ("h=from:", "l=-1; h=from:", malformed("l")),
        ("x=1764600000", "x=1763000000", malformed("x")),
        (
            "x=1764600000",
            "x=1764500000",
            Some(Reason::Expired(Timestamp::from_second(1_764_500_000).ok())),
        ),
        ("h=from:", "d=b.example; h=from:", malformed("d=b.example")),
    ] {
        assert_eq!(reason(&signed.replacen(from, to, 1)), expected, "{to}");
    }
}

#[test]
fn checks_a_limited_number_of_signatures() {
    let one = "DKIM-Signature: v=1\n".repeat(MOST_SIGNATURES + 5);
    let message = Message::parse(format!("{one}{PLAIN}").as_bytes()).unwrap();
    assert_eq!(signatures(&message).count(), MOST_SIGNATURES);
}

fn assert_change(file: &str, expected: Option<&FieldChange>) {
    let message = Message::parse(file.as_bytes()).expect("a message");
    let (own, signature) = signatures(&message).next().expect("a signature");
    let key = Key::parse(&key_record()).expect("a key");
    let found = of_fields(&message.fields, &signature.expect("a right one"), own, &key);
    assert_eq!(found.as_ref(), expected);
}

#[test]
fn finds_out_what_changed() {
    let signed = sign(PLAIN, &format!("{TAGS}:to"));
    let added = format!("To: c@c.example\n{signed}");
    assert_change(&added, Some(&FieldChange::Added("To".into())));
    for mark in ["[list] ", "***SPAM*** ", "EXTERNAL: ", "(x) [y] "] {
        let marked = signed.replace("Subject: ", &format!("Subject: {mark}"));
        assert_change(&marked, Some(&FieldChange::Subject));
    }
    let rewritten = signed.replace(
        "From: a@a.example",
        "From: l@l.example\nReply-To: a@a.example",
    );
    assert_change(&rewritten, Some(&FieldChange::From("Reply-To".into())));
    let simple = sign(
        PLAIN,
        "d=a.example; s=s; c=simple/simple; h=from:to:subject",
    );
    assert_change(
        &simple.replace("An  order", "An \n order"),
        Some(&FieldChange::Folding),
    );
    assert_change(&signed.replace("An  order", "Another"), None);
}

#[test]
fn finds_a_text_that_was_added() {
    let signed = sign(PLAIN, TAGS);
    let count = |file: &str| {
        let message = Message::parse(file.as_bytes()).unwrap();
        let (_, signature) = signatures(&message).next().unwrap();
        added_lines(&Hashed::new(&message, &message.body), &signature.unwrap())
    };
    assert_eq!(count(&format!("{signed}-- \nlist\n")), Some(2));
    assert_eq!(count(&signed.replace("Hello", "Hallo")), None);
}

/// The example of RFC 8463, which has a signature of each kind.
#[test]
fn proves_the_example_of_the_standard() {
    let file = include_str!("../../tests/messages/rfc8463.eml");
    let dns = Recorded::parse(include_bytes!("../../tests/messages/rfc8463.dns")).unwrap();
    let message = Message::parse(file.as_bytes()).unwrap();
    let hashed = Hashed::new(&message, &message.body);
    let checked = check(&hashed, Timestamp::UNIX_EPOCH, &dns);
    let results: Vec<_> = checked.iter().map(|one| (one.outcome, one.bits)).collect();
    assert_eq!(
        results,
        [(Outcome::Pass, None), (Outcome::Pass, Some(1024))]
    );
}

#[test]
fn refuses_keys_of_the_wrong_size() {
    let signed = sign(PLAIN, TAGS).replacen("a=ed25519-sha256", "a=rsa-sha256", 1);
    let with = |bytes: usize| {
        let key = STANDARD.encode(key::tests::wrapped(&vec![0x7f; bytes]));
        run_with(&signed, &format!("v=DKIM1; p={key}"))
    };
    assert_eq!(with(64).reason, Some(Reason::TooShort(511)));
    assert_eq!(with(256).reason, Some(Reason::WrongKey));
    let long = with(1100);
    assert_eq!(
        (long.outcome, long.reason),
        (Outcome::Unknown, Some(Reason::TooLong(8799)))
    );
    assert_eq!(
        run_with(&signed, &key_record()).reason,
        Some(Reason::OtherAlgorithm)
    );
}
