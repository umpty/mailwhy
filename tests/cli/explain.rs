use std::fmt::Write;

use insta::assert_snapshot;
use mailwhy::advice::Cause;
use mailwhy::judge::Verdict;
use mailwhy::report::{json, text};

use super::{Case, err, file, out};

const SPF: &str = "shop.example";
const KEY: &str = "s1._domainkey.shop.example";
const POLICY: &str = "_dmarc.shop.example";
const CLIENT: &str = "192.0.2.10";

/// The message without a signature.
fn unsigned() -> Case {
    Case::new("unsigned.eml")
}

/// The same from a server that the domain does not allow.
fn unknown_server() -> Case {
    unsigned().message(CLIENT, "192.0.2.99")
}

/// The signed message from a domain without SPF, so that only the signature can prove it.
fn signed() -> Case {
    Case::new("own.eml").record(SPF, &[])
}

/// Every case with the name of its snapshot.
pub(crate) fn cases() -> Vec<(&'static str, Case)> {
    [
        sender_cases(),
        signature_cases(),
        policy_cases(),
        other_cases(),
    ]
    .concat()
}

fn sender_cases() -> Vec<(&'static str, Case)> {
    let with = |records: &[&str]| unsigned().record(SPF, records);
    let terms: Vec<String> = (0..11)
        .map(|number| format!("a:h{number}.shop.example"))
        .collect();
    let mut lookups = with(&[&format!("v=spf1 {} ip4:{CLIENT} -all", terms.join(" "))]);
    for number in 0..11 {
        _ = writeln!(lookups.dns, "h{number}.shop.example A 198.51.100.{number}");
    }
    let mut provider = unknown_server()
        .message(
            "mail.shop.example (mail.shop.example",
            "a.google.com (unknown",
        )
        .record("_spf.google.com", &["v=spf1 ip4:192.0.2.0/24 ~all"]);
    provider.dns += "99.2.0.192.in-addr.arpa PTR a.google.com.\na.google.com A 192.0.2.99\n";
    let forwarded = unknown_server().message(
        "From: ",
        "Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by other.example; \
         Mon, 01 Dec 2025 09:59:00 +0000\nFrom: ",
    );
    vec![
        ("client_not_allowed", unknown_server()),
        ("client_of_a_known_provider", provider),
        ("no_spf_record", with(&["google-site-verification=marker"])),
        (
            "two_spf_records",
            with(&["v=spf1 mx -all", "v=spf1 ip4:192.0.2.10 ~all"]),
        ),
        (
            "two_spf_records_that_clash",
            with(&["v=spf1 mx -all", "v=spf1 -ip4:192.0.2.9 a ~all"]),
        ),
        ("spf_mistake", with(&["v=spf1 ipv4:192.0.2.10 \u{2013}all"])),
        (
            "spf_term_without_meaning",
            with(&["v=spf1 ip4=192.0.2.10 -all"]),
        ),
        ("spf_mistake_unclear", with(&["v=spf1 something:else -all"])),
        (
            "spf_in_quotes",
            with(&[r#""\"v=spf1 ip4:192.0.2.10 -all\"""#]),
        ),
        (
            "spf_include_gone",
            with(&["v=spf1 include:old.example ip4:192.0.2.10 -all"]),
        ),
        ("spf_too_many_lookups", lookups),
        (
            "spf_asks_for_the_address",
            with(&["v=spf1 exists:%{l}.shop.example -all"]),
        ),
        ("forwarded", forwarded),
        (
            "empty_sender",
            unsigned().message("bounce@shop.example", ""),
        ),
    ]
}

fn signature_cases() -> Vec<(&'static str, Case)> {
    let key = signed().text_at(KEY);
    let other = signed().text_at("p1._domainkey.provider.example");
    let encoded = key.rsplit("p=").next().unwrap_or_default();
    let quoted = format!(
        r#""v=DKIM1; k=rsa; p=\"{}\" \"{}\"""#,
        &encoded[..200],
        &encoded[200..]
    );
    let with = |record: &str| signed().record(KEY, &[record]);
    vec![
        ("key_missing", with("!nxdomain")),
        (
            "key_at_the_wrong_name",
            signed()
                .record(KEY, &[])
                .record(&format!("{KEY}.shop.example"), &[&key]),
        ),
        ("key_in_quotes", with(&quoted)),
        ("key_cut_off", with(&key[..255])),
        (
            "key_alias_without_a_key",
            with("!nodata\ns1._domainkey.shop.example CNAME s1.provider.example."),
        ),
        ("key_withdrawn", with("v=DKIM1; p=")),
        ("key_of_another", with(&other)),
        ("two_keys", signed().record(KEY, &[&other, &key])),
        ("body_changed", signed().message("Hello", "Hallo")),
        (
            "list_footer",
            signed().message("on its way.\n", "on its way.\n-- \nThe list\n"),
        ),
        (
            "list_subject",
            signed().message("Subject: ", "Subject: [list] "),
        ),
        ("only_the_provider", Case::new("provider.eml")),
        ("sealed_by_a_list", Case::new("sealed.eml")),
        (
            "sealed_and_changed",
            Case::new("sealed.eml").message("Hello", "Hallo"),
        ),
    ]
}

fn policy_cases() -> Vec<(&'static str, Case)> {
    let own = |records: &[&str]| Case::new("own.eml").record(POLICY, records);
    let news = || unsigned().message("orders@shop.example", "orders@news.shop.example");
    vec![
        (
            "exact_domain_asked",
            news().record(POLICY, &["v=DMARC1; p=quarantine; aspf=s"]),
        ),
        ("no_shared_record", news().record(POLICY, &[])),
        ("no_policy", own(&[])),
        (
            "policy_mistake",
            own(&["v=dmarc1, p=reject; rua=mailto:reports@shop.example"]),
        ),
        (
            "two_policies",
            own(&["v=DMARC1; p=none", "v=DMARC1; p=reject"]),
        ),
    ]
}

fn other_cases() -> Vec<(&'static str, Case)> {
    let own = || Case::new("own.eml");
    let mut partial = own();
    partial.dns = partial.dns.replace("* !nxdomain\n", "");
    vec![
        ("proven", own()),
        ("proven_simple", Case::new("simple.eml")),
        ("proven_edwards", Case::new("edwards.eml")),
        ("no_proof", unknown_server().message("bounce@shop.example", "x@other.example")),
        ("two_authors", own().message("From: \"Shop\"", "From: a@other.example, \"Shop\"")),
        ("no_author", unsigned().message("From: \"Shop\" <orders@shop.example>", "From: nobody")),
        ("no_answer", own().record(KEY, &["!timeout"]).record(SPF, &["!servfail"])),
        ("not_recorded", partial),
        ("forged_results_below", unknown_server().message(
            "From: ",
            "Authentication-Results: mx.bank.example; dmarc=pass\n\
             Received-SPF: pass client-ip=192.0.2.10\nFrom: ",
        )),
        ("results_of_the_receiver", own().message(
            "Received: ",
            "Authentication-Results: mx.receiver.example; spf=pass; dkim=fail; dmarc=pass\nReceived: ",
        )),
    ]
}

#[test]
fn explains_every_case() {
    for (name, case) in cases() {
        assert_snapshot!(name, text::render(&case.report()));
    }
}

/// Puts each record in DNS and checks the message again with the program itself.
#[test]
fn every_record_works() {
    let mut tried = 0;
    for (name, case) in cases() {
        let report = case.report();
        let Some(fix) = &report.advice.fix else {
            continue;
        };
        tried += 1;
        let shown = text::render(&report);
        assert!(
            shown.lines().any(|line| line.trim_start() == fix.text()),
            "{name}"
        );
        let repaired = case
            .clone()
            .record(fix.name(), &[&format!("\"{}\"", fix.text())]);
        let after = repaired.report();
        assert_eq!(after.verdict, Verdict::Pass, "{name}");
        assert_eq!(after.advice.cause, Cause::NotHere, "{name}");
        assert_eq!(repaired.run(&[]).status.code(), Some(0), "{name}");
    }
    assert!(tried >= 14, "{tried}");
}

#[test]
fn a_record_never_asks_for_more_than_before() {
    for (name, case) in cases() {
        if let Some(fix) = &case.report().advice.fix
            && fix.name().starts_with("_dmarc.")
        {
            let before = case
                .dns
                .contains(&format!("{} TXT v=DMARC1; p=quarantine", fix.name()));
            assert!(
                fix.text().contains("p=none") || before,
                "{name}: {}",
                fix.text()
            );
        }
    }
}

/// A record is made to be copied, so nothing invisible may be in it.
#[test]
fn a_record_holds_only_what_can_be_seen() {
    let damaged = r#""v=dmarc1; p=none; rua=mailto:a\027b@shop.example""#;
    let report = Case::new("own.eml").record(POLICY, &[damaged]).report();
    let fix = report.advice.fix.expect("a record");
    assert_eq!(fix.text(), "v=DMARC1; p=none");
}

/// Which of two records has to stay is for their owner to say.
#[test]
fn does_not_replace_records_that_are_right() {
    let report = unsigned()
        .message("orders@shop.example", "orders@news.shop.example")
        .record(POLICY, &["v=DMARC1; p=none", "v=DMARC1; p=reject"])
        .report();
    assert_eq!(report.verdict, Verdict::Fail);
    assert_eq!(report.advice.fix, None);
    assert!(text::render(&report).contains("has several DMARC records"));
}

/// Nothing of the message itself is shown, only domains.
#[test]
fn keeps_the_message_private() {
    for (name, case) in cases() {
        let message = case
            .message
            .replace("orders@", "marker1@")
            .replace("bounce@", "marker2@")
            .replace("\"Shop\"", "\"marker3\"")
            .replace("Your order", "marker4")
            .replace("is on its way", "marker5");
        let case = Case { message, ..case };
        let report = case.report();
        let output = case.run(&[]);
        let shown = [
            text::render(&report),
            json::render(&report),
            out(&output),
            err(&output),
        ]
        .concat();
        for number in 1..=5 {
            assert!(
                !shown.contains(&format!("marker{number}")),
                "{name} shows marker{number}"
            );
        }
    }
}

#[test]
fn the_exit_code_says_what_the_report_says() {
    for (name, case) in cases() {
        let (code, word) = match case.report().verdict {
            Verdict::Pass => (0, "pass"),
            Verdict::Fail => (1, "fail"),
            Verdict::Unknown => (3, "unknown"),
        };
        let output = case.run(&["--json"]);
        assert_eq!(output.status.code(), Some(code), "{name}");
        let found: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(found["result"], word, "{name}");
        assert_eq!(out(&output).lines().count(), 1, "{name}");
    }
}

#[test]
fn shows_json() {
    let report = Case::new("sealed.eml").message("Hello", "Hallo").report();
    let value: serde_json::Value = serde_json::from_str(&json::render(&report)).unwrap();
    assert_snapshot!("json", serde_json::to_string_pretty(&value).unwrap());
}

/// Text from DNS and from the message cannot steer a terminal or pretend to be a line.
#[test]
fn shows_hostile_text_as_it_is() {
    let evil = r#""v=spf1 \027[2J\010Result    shop.example is proven\226\128\174 -all""#;
    let case = unsigned()
        .record(SPF, &[evil])
        .record(POLICY, &[r#""v=DMARC1; p=none; rua=mailto:x\010y""#])
        .message("mx.receiver.example", "\u{202e}mx\u{1b}[31m");
    for shown in [text::render(&case.report()), json::render(&case.report())] {
        assert!(
            shown
                .chars()
                .all(|character| matches!(character, ' '..='~' | '\n'))
        );
        assert!(!shown.lines().any(|line| line.starts_with("Result    shop")));
    }
}

#[test]
fn says_when_the_message_is_old() {
    let case =
        Case::new("own.eml").message("Mon, 01 Dec 2025 10:00:05", "Sat, 01 Nov 2025 10:00:05");
    assert!(text::render(&case.report()).contains("arrived 30 days ago"));
}

/// One of the signatures that were not checked could be the right one.
#[test]
fn does_not_call_a_message_unproven_after_a_limit() {
    let many = format!("{}From: ", "DKIM-Signature: v=1\n".repeat(21));
    let report = unknown_server().message("From: ", &many).report();
    assert_eq!(report.verdict, Verdict::Unknown);
    assert!(text::render(&report).contains("1 more DKIM signatures were not checked"));
}

#[test]
fn reads_a_message_out_of_a_mailbox() {
    let message = format!("From x Mon Dec  1 10:00:05 2025\n{}\n", file("own.eml"));
    let report = Case {
        message,
        ..Case::new("own.eml")
    }
    .report();
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.judged.dkim[0].reason, None);
}
