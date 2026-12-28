use std::fmt::Write;

use serde_json::Value;

use super::{Case, file, out};

const SPF: &str = "shop.example";
const POLICY: &str = "_dmarc.shop.example";
const STRANGER: &str = "203.0.113.66";
const OWN: &str = "Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by mx.receiver.example (Postfix) with ESMTPS id 2; Mon, 01 Dec 2025 09:59:00 +0000\n";

/// A stranger who writes in the name of the domain, with these fields of his own.
fn stranger(line: &str, own_fields: &str) -> Case {
    let message = file("unsigned.eml");
    let start = message.find("From: ").expect("a field");
    let received = format!("Received: {line}; Mon, 01 Dec 2025 10:00:05 +0000\n");
    let message = format!(
        "Return-Path: <bounce@shop.example>\n{received}{own_fields}{}",
        &message[start..]
    );
    Case {
        message,
        ..Case::new("unsigned.eml")
    }
}

fn evil(own_fields: &str) -> Case {
    let line = format!("from evil.example (unknown [{STRANGER}]) by mx.receiver.example (Postfix)");
    stranger(&line, own_fields)
}

struct Shown {
    text: String,
    json: Value,
    code: Option<i32>,
}

fn show(case: &Case) -> Shown {
    let text = case.run(&[]);
    let json = serde_json::from_slice(&case.run(&["--json"]).stdout).expect("JSON");
    Shown {
        text: out(&text),
        json,
        code: text.status.code(),
    }
}

/// The advice begins with what has to be true, and names the other possibility.
fn assert_condition(shown: &Shown, name: &str) {
    let text = &shown.text;
    let fix = text
        .find("Fix  ")
        .unwrap_or_else(|| panic!("{name}: {text}"));
    assert!(
        text[fix..].starts_with("Fix       Only if "),
        "{name}: {text}"
    );
    assert!(text[fix..].contains("forged"), "{name}: {text}");
}

#[test]
fn a_line_that_a_stranger_wrote_is_never_believed() {
    for line in [
        "from evil.example (unknown [172.17.0.1]) by mx.receiver.example (Postfix)",
        "from evil.example by mx.receiver.example",
        "from vps1.receiver.example (vps1.receiver.example [203.0.113.66]) by mx1.receiver.example",
        "from localhost (localhost [127.0.0.1]) by mx.receiver.example (Postfix)",
        "from mx.receiver.example (mx.receiver.example [172.17.0.1]) by mx.receiver.example",
        "from [192.0.2.10] ([192.0.2.10]) (unknown [203.0.113.66]) by mx.receiver.example",
    ] {
        for more in [
            String::new(),
            format!("Received-SPF: pass client-ip=192.0.2.10\n{OWN}"),
        ] {
            let shown = show(&stranger(line, &format!("{OWN}{more}")));
            assert_eq!(shown.json["client"]["address"], Value::Null, "{line}");
            assert_eq!(shown.code, Some(3), "{line}: {}", shown.text);
            assert!(shown.text.contains("Give --client"), "{}", shown.text);
            assert!(
                shown.text.contains("192.0.2.10, if your") || shown.text.contains("wrote the line")
            );
            assert_eq!(shown.json["fix"], Value::Null, "{line}");
        }
        let case = stranger(line, OWN);
        assert_eq!(
            case.run(&["--client", STRANGER]).status.code(),
            Some(1),
            "{line}"
        );
        assert_eq!(
            case.run(&["--client", "192.0.2.10"]).status.code(),
            Some(0),
            "{line}"
        );
    }
}

/// The right signature of the domain proves a message, whoever handed it over.
#[test]
fn a_signature_counts_without_a_client() {
    let case = Case::new("own.eml").message("(mail.shop.example [192.0.2.10])", "(x [172.17.0.1])");
    let shown = show(&case);
    assert_eq!(
        (shown.code, &shown.json["unknown"]),
        (Some(0), &Value::Bool(true))
    );
}

#[test]
fn a_record_that_lets_everybody_send_is_never_proposed() {
    let names = |records: &[&str]| {
        evil("")
            .record(SPF, records)
            .record("open.example", &["v=spf1 +all"])
            .record("half.example", &["v=spf1 ip4:0.0.0.0/1 ~all"])
    };
    for records in [
        &["v=spf1 ipv4:192.0.2.10 +all"][..],
        &["v=spf1 ip4: 192.0.2.10 all"],
        &["v=spf1 include:gone.example +all"],
        &["v=spf1 a  +all", "v=spf1 a +all"],
        &["v=spf1 a +all", "v=spf1 a +all"],
        &["v=spf1 ipv4:0.0.0.0/0 -all"],
        &["v=spf1 ipv4:0.0.0.0/1 ip4:128.0.0.0/1 -all"],
        &["v=spf1 ipv4:192.0.2.10 include:open.example -all"],
        &["v=spf1 ipv4:192.0.2.10 redirect=open.example"],
        &[
            "v=spf1 include:half.example -all",
            "v=spf1 ip4:128.0.0.0/1 -all",
        ],
        &["v=spf1 include:gone.example a:shop.example/0 -all"],
    ] {
        let shown = show(&names(records));
        assert_eq!(
            shown.json["fix"],
            Value::Null,
            "{records:?}: {}",
            shown.text
        );
        assert_eq!(shown.code, Some(1), "{records:?}");
        if shown.json["cause"] == "open-record" {
            assert!(
                shown
                    .text
                    .contains("lets everybody send, which proves nothing"),
                "{}",
                shown.text
            );
        } else {
            assert_condition(&shown, records[0]);
        }
    }
}

#[test]
fn a_pass_by_a_record_for_everybody_proves_nothing() {
    for record in ["v=spf1 +all", "v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all"] {
        let shown = show(&evil("").record(SPF, &[record]));
        assert_eq!(
            (shown.code, &shown.json["spf"]["result"]),
            (Some(1), &"pass".into())
        );
        assert_eq!(shown.json["cause"], "open-record");
        assert!(shown.text.contains("proves nothing"), "{}", shown.text);
    }
}

/// What passes only because everybody may send is no reason to loosen the policy for it.
#[test]
fn an_open_record_is_no_proof_for_other_records() {
    for policy in ["v=DMARC1; p=quarantine; aspf=s", "!nxdomain"] {
        let shown = show(
            &evil("")
                .message("orders@shop.example", "orders@news.shop.example")
                .record(SPF, &["v=spf1 +all"])
                .record(POLICY, &[policy]),
        );
        assert_eq!(
            (shown.code, &shown.json["fix"]),
            (Some(1), &Value::Null),
            "{}",
            shown.text
        );
        assert!(!shown.text.contains("is proven"), "{}", shown.text);
    }
}

#[test]
fn every_sender_record_has_the_condition() {
    for records in [
        &["v=spf1 ipv4:192.0.2.10 ip4:203.0.0.0/8 -all"][..],
        &[
            "v=spf1 ip4:192.0.2.10 -all",
            "v=spf1 ip4:203.0.113.0/24 -all",
        ],
        &["v=spf1 include:gone.example ip4:203.0.113.0/24 -all"],
        &["v=spf1 ip4=203.0.113.66 -all"],
        &["v=spf1 -all"],
        &[],
    ] {
        let shown = show(&evil("").record(SPF, records));
        assert_eq!(
            shown.json["fix"]["only_if_known"], STRANGER,
            "{records:?}: {}",
            shown.text
        );
        assert_condition(&shown, &format!("{records:?}"));
    }
}

const JUNK: &str = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=shop.example; s=SELECTOR;\n h=from:to; bh=YQ==; b=YQ==\n";

#[test]
fn a_signature_of_a_stranger_does_not_become_a_key() {
    for selector in ["evil", "s1"] {
        let shown = show(&evil(&JUNK.replace("SELECTOR", selector)));
        assert_condition(&shown, selector);
        assert!(
            !shown.text.contains("changed after signing"),
            "{}",
            shown.text
        );
        assert!(
            !shown.text.contains("changed the message"),
            "{}",
            shown.text
        );
        assert!(shown.text.contains("does not match"), "{}", shown.text);
    }
    // The hash of the body is right in these, so that the key decides.
    let signed = file("own.eml");
    let signature = &signed[signed.find("DKIM-Signature").unwrap()..signed.find("From: ").unwrap()];
    let other = show(&evil(&signature.replace("s=s1;", "s=evil;")));
    assert_condition(&other, "other selector");
    assert!(other.text.contains("If it knows"), "{}", other.text);
    let changed = signature.replacen(" b=", " b=AAAA", 1);
    let same = show(&evil(&changed));
    assert_condition(&same, "own selector");
    assert!(
        same.text.contains("Do not replace the key"),
        "{}",
        same.text
    );
    assert!(
        !same.text.to_lowercase().contains("publish the"),
        "{}",
        same.text
    );
}

/// Every advice for a message that is not proven has the condition, whatever the cause.
#[test]
fn every_advice_has_the_condition() {
    for (name, case) in super::explain::cases() {
        let shown = show(&case);
        if shown.code == Some(1) && shown.json["cause"] != "open-record" {
            assert_condition(&shown, name);
        }
    }
}

#[test]
fn an_alias_holds_no_other_record() {
    let with = |mut case: Case, name: &str, target: &str, record: &str| {
        case = case.record(name, &[]).record(target, &[record]);
        _ = writeln!(case.dns, "{name} CNAME {target}.");
        case
    };
    let bounce = evil("").message("bounce@shop.example", "bounce@em1.shop.example");
    let bounce = with(
        bounce,
        "em1.shop.example",
        "u1.vendor.example",
        "v=spf1 ip4:198.51.100.1 -all",
    );
    let key = "s1._domainkey.shop.example";
    let restricted = Case::new("own.eml")
        .text_at(key)
        .replace("k=rsa;", "k=rsa; s=tlsrpt;");
    let key_case = with(
        Case::new("own.eml").record(SPF, &[]),
        key,
        "s1.vendor.example",
        &restricted,
    );
    let strict =
        Case::new("unsigned.eml").message("orders@shop.example", "orders@news.shop.example");
    let strict = with(
        strict,
        POLICY,
        "dmarc.vendor.example",
        "v=DMARC1; p=reject; aspf=s",
    );
    let policy = with(
        Case::new("own.eml"),
        POLICY,
        "dmarc.vendor.example",
        "v=DMARC1; p=nothing",
    );
    for (case, name, target) in [
        (bounce, "em1.shop.example", "u1.vendor.example"),
        (key_case, key, "s1.vendor.example"),
        (strict, POLICY, "dmarc.vendor.example"),
        (policy, POLICY, "dmarc.vendor.example"),
    ] {
        let shown = show(&case);
        assert_eq!(shown.json["fix"], Value::Null, "{name}: {}", shown.text);
        assert_eq!(shown.json["alias"]["name"], name, "{}", shown.text);
        assert_eq!(shown.json["alias"]["target"], target, "{}", shown.text);
        assert!(
            shown
                .text
                .contains(&format!("{name} is an alias (CNAME) of {target}"))
        );
        assert!(!shown.text.contains("Checked"), "{}", shown.text);
    }
}

#[test]
fn a_record_is_not_proposed_when_the_alias_is_not_known() {
    let mut case = evil("");
    case.dns += "shop.example CNAME !timeout\n";
    let shown = show(&case);
    assert_eq!(shown.json["fix"], Value::Null, "{}", shown.text);
}

#[test]
fn records_that_do_not_fit_together_are_not_proposed() {
    let filler = "x".repeat(4000);
    let shown = show(&evil("").record(SPF, &["v=spf1 ip4:192.0.2.10 -all", &filler]));
    assert!(shown.json["fix"].is_object(), "{}", shown.text);
    assert!(shown.text.contains("RFC 7208"), "{}", shown.text);
    let filler = "x".repeat(4100);
    let shown = show(&evil("").record(SPF, &["v=spf1 ip4:192.0.2.10 -all", &filler]));
    assert_eq!(shown.json["fix"], Value::Null, "{}", shown.text);
}

#[test]
fn a_record_comes_in_strings_that_dns_takes() {
    let key = "s1._domainkey.shop.example";
    let text = Case::new("own.eml")
        .text_at(key)
        .replace("v=DKIM1", "v=DKIM");
    let shown = show(&Case::new("own.eml").record(SPF, &[]).record(key, &[&text]));
    let strings: Vec<&str> = shown.json["fix"]["strings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(strings.len() > 1 && strings.iter().all(|one| (1..=255).contains(&one.len())));
    assert_eq!(strings.concat(), shown.json["fix"]["value"]);
}

#[test]
fn a_filter_of_the_receiver_is_a_third_possibility() {
    let filter = "from filter7.cloudfilter.example (filter7.cloudfilter.example [198.51.100.7]) by mx.receiver.example";
    let below = "Received: from out.shop.example (out.shop.example [198.51.100.9]) by filter7.cloudfilter.example with ESMTPS; Mon, 01 Dec 2025 10:00:00 +0000\n";
    let shown = show(&stranger(filter, below));
    assert!(
        shown.text.contains("filter or a forwarder of the receiver"),
        "{}",
        shown.text
    );
    assert!(
        shown.text.contains("--client 198.51.100.9"),
        "{}",
        shown.text
    );
    assert!(
        !shown.text.contains("If it is not, this message is forged"),
        "{}",
        shown.text
    );
    assert_condition(&shown, "filter");
}

#[test]
fn a_repair_says_what_it_leaves_out() {
    let left_out = |case: Case| {
        let shown = show(&case);
        let parts = shown.json["fix"]["leaves_out"].as_array().cloned();
        let parts = parts.unwrap_or_else(|| panic!("no record: {}", shown.text));
        let parts: Vec<String> = parts
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(
            shown.text.contains("It leaves out: "),
            !parts.is_empty(),
            "{}",
            shown.text
        );
        (parts, shown)
    };
    let policy = "v=DMARC1; p=reject; sp=rejct; ruf=mailto:r@shop.example; adkim=s";
    let (parts, shown) = left_out(Case::new("own.eml").record(POLICY, &[policy]));
    assert_eq!(parts, ["p=reject", "sp=rejct"]);
    assert_eq!(
        shown.json["fix"]["value"],
        "v=DMARC1; p=none; ruf=mailto:r@shop.example; adkim=s"
    );
    assert!(
        shown.text.contains("Put that policy back"),
        "{}",
        shown.text
    );

    let key = "s1._domainkey.shop.example";
    let right = Case::new("own.eml").text_at(key);
    let public = right.rsplit("p=").next().unwrap();
    let with = |record: String| {
        Case::new("own.eml")
            .record(SPF, &[])
            .record(key, &[&record])
    };
    let (parts, shown) = left_out(with(format!("v=DKIM; t=s; s=email; h=sha256; p={public}")));
    assert_eq!(parts, [""; 0]);
    let value = shown.json["fix"]["value"].as_str().unwrap();
    assert!(
        value.starts_with("v=DKIM1; k=rsa; t=s; s=email; h=sha256; p="),
        "{value}"
    );
    let (parts, _) = left_out(with(format!("v=DKIM1; t=s; h=sha1; p={public}")));
    assert_eq!(parts, ["h=sha1"]);

    let two = ["v=spf1 mx -all", "v=spf1 ip4:203.0.113.66 ~all"];
    assert_eq!(left_out(evil("").record(SPF, &two)).0, ["-all"]);
    let relaxed = Case::new("unsigned.eml")
        .message("orders@shop.example", "orders@news.shop.example")
        .record(POLICY, &["v=DMARC1; p=quarantine; aspf=s"]);
    assert_eq!(left_out(relaxed).0, ["aspf=s"]);
}

#[test]
fn hosts_that_are_gone_are_named() {
    let case = evil("").record(SPF, &["v=spf1 a:x.example mx:y.example a:z.example -all"]);
    let shown = show(&case);
    assert_eq!(shown.json["fix"], Value::Null, "{}", shown.text);
    assert!(
        shown
            .text
            .contains("These do not exist: x.example, y.example, z.example."),
        "{}",
        shown.text
    );
}

/// A check that could not be made leaves the result open, with a DMARC record and without one.
#[test]
fn an_open_check_leaves_the_result_open() {
    let case = Case::new("own.eml")
        .record("s1._domainkey.shop.example", &["!timeout"])
        .record(SPF, &[]);
    assert_eq!(show(&case).code, Some(3));
    let without = case.record(POLICY, &[]);
    let shown = show(&without);
    assert_eq!(shown.json["dmarc"]["result"], "none");
    assert_eq!(shown.code, Some(3), "{}", shown.text);
}

#[test]
fn a_domain_that_lets_everybody_send_is_wrong() {
    let directory = tempfile::tempdir().unwrap();
    let names = directory.path().join("names").display().to_string();
    std::fs::write(&names, "* !nxdomain\nshop.example TXT v=spf1 +all\n").unwrap();
    let output = super::run(&["--domain", "shop.example", "--dns", &names]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        out(&output).contains("wrong     it lets everybody send"),
        "{}",
        out(&output)
    );
}

/// Signatures over many different lengths of a large body are checked in one reading.
#[test]
fn many_lengths_do_not_take_long() {
    let signature = |length: usize| {
        JUNK.replace("SELECTOR", "s1")
            .replace("h=from", &format!("l={}; h=from", 9_000_000 + length))
    };
    let signatures: String = (0..20).map(signature).collect();
    let mut case = evil(&signatures);
    case.message += &">From x\n".repeat(1_500_000);
    case.message
        .insert_str(0, "From x Mon Dec  1 10:00:05 2025\n");
    let started = std::time::Instant::now();
    assert_eq!(case.report().judged.dkim.len(), 20);
    assert!(started.elapsed().as_secs() < 100, "{:?}", started.elapsed());
}

/// What the client called itself decides here, and not every line shows that for certain.
#[test]
fn a_name_that_is_not_known_decides_nothing() {
    let record = "v=spf1 exists:%{h}.list.shop.example -all";
    let make = |from: &str| {
        let line = format!("from {from} by mx.receiver.example (Postfix)");
        let mut case = stranger(&line, "").record(SPF, &[record]);
        _ = writeln!(case.dns, "mail.shop.example.list.shop.example A 127.0.0.2");
        case
    };
    for from in [
        "x([203.0.113.66]) (unknown [203.0.113.66])",
        "mail.shop.example([203.0.113.66]) (unknown [203.0.113.66])",
        "mail.shop.example y (unknown [203.0.113.66])",
        "[203.0.113.66] (unknown [203.0.113.66])",
        "unknown (HELO ) (203.0.113.66)",
    ] {
        let case = make(from);
        let shown = show(&case);
        assert_eq!(shown.json["client"]["address"], STRANGER, "{from}");
        assert_eq!(shown.json["spf"]["result"], "unknown", "{from}");
        assert_eq!(shown.code, Some(3), "{from}: {}", shown.text);
        assert!(shown.text.contains("--helo"), "{from}: {}", shown.text);
        let given = case.run(&["--helo", "mail.shop.example"]);
        assert_eq!(given.status.code(), Some(0), "{from}: {}", out(&given));
        let given = case.run(&["--helo", "other.example"]);
        assert_eq!(given.status.code(), Some(1), "{from}: {}", out(&given));
    }
    let shown = show(&make("evil.example (unknown [203.0.113.66])"));
    assert_eq!(shown.code, Some(1), "{}", shown.text);
}

/// A record that answers the same for every client lets everybody send, whatever macros and
/// records it goes through. It is wrong first, and nothing is proposed that keeps it open.
#[test]
fn a_record_that_lets_everybody_by_a_macro_is_wrong_first() {
    for (record, names) in [
        (
            "v=spf1 exists:%{o}.x.shop.example -all",
            "shop.example.x.shop.example A 127.0.0.2\n",
        ),
        (
            "v=spf1 exists:%{v}.x.shop.example -all",
            "in-addr.x.shop.example A 127.0.0.2\n",
        ),
        (
            "v=spf1 exists:%{h}.x.shop.example -all",
            "shop.example.x.shop.example A 127.0.0.2\n",
        ),
        (
            "v=spf1 include:%{o}.inc.shop.example -all",
            "shop.example.inc.shop.example TXT v=spf1 +all\n",
        ),
        (
            "v=spf1 include:list.shop.example -all",
            "list.shop.example TXT v=spf1 exists:%{o}.x.shop.example -all\nshop.example.x.shop.example A 127.0.0.2\n",
        ),
        (
            "v=spf1 -ip4:203.0.113.66 exists:%{o}.x.shop.example -all",
            "shop.example.x.shop.example A 127.0.0.2\n",
        ),
    ] {
        let mut case = evil("").record(SPF, &[record]);
        case.dns += names;
        let shown = show(&case);
        assert_eq!(shown.code, Some(1), "{record}: {}", shown.text);
        assert_eq!(
            shown.json["cause"], "open-record",
            "{record}: {}",
            shown.text
        );
        assert_eq!(shown.json["fix"], Value::Null, "{record}: {}", shown.text);
        assert!(
            !shown.text.contains("is proven"),
            "{record}: {}",
            shown.text
        );
        let first = shown.text.find("Cause").expect("a cause");
        assert!(
            shown.text[first..].starts_with("Cause     The SPF record lets everybody send"),
            "{record}: {}",
            shown.text
        );

        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("names").display().to_string();
        std::fs::write(&file, format!("* !nxdomain\n{}", case.dns)).unwrap();
        let domain = super::run(&["--domain", SPF, "--dns", &file]);
        assert_eq!(domain.status.code(), Some(1), "{record}: {}", out(&domain));
        assert!(
            out(&domain).contains("it lets everybody send"),
            "{record}: {}",
            out(&domain)
        );
    }
}

/// A record that goes in front of a refusal of the owner says so.
#[test]
fn a_repair_names_the_refusal_that_it_overrules() {
    let shown = show(&evil("").record(SPF, &["v=spf1 -ip4:203.0.113.66 ip4:192.0.2.10 -all"]));
    assert_eq!(
        shown.json["fix"]["overrules"], "-ip4:203.0.113.66",
        "{}",
        shown.text
    );
    assert!(
        shown.text.contains(
            "You refuse this server now with -ip4:203.0.113.66. If that is right, change nothing."
        ),
        "{}",
        shown.text
    );
    assert_condition(&shown, "refusal");
    let plain = show(&evil("").record(SPF, &["v=spf1 ip4:192.0.2.10 -all"]));
    assert_eq!(
        plain.json["fix"]["overrules"],
        Value::Null,
        "{}",
        plain.text
    );
}

/// A mistake in a record that also lets everybody send: the open record is said in the same answer.
#[test]
fn a_mistake_in_an_open_record_is_called_open() {
    for record in [
        "v=spf1 ipv4:192.0.2.10 +all",
        "v=spf1 ip4: 192.0.2.10 all",
        "v=spf1 include:gone.example +all",
    ] {
        let shown = show(&evil("").record(SPF, &[record]));
        assert_eq!(
            shown.json["cause"], "open-record",
            "{record}: {}",
            shown.text
        );
        assert_eq!(shown.json["fix"], Value::Null, "{record}: {}", shown.text);
        assert_eq!(shown.code, Some(1), "{record}");
        let corrected = "With the mistake corrected, the SPF record lets everybody send";
        assert_eq!(
            shown.text.contains(corrected),
            !record.contains("gone.example"),
            "{record}: {}",
            shown.text
        );
    }
    let plain = show(&evil("").record(SPF, &["v=spf1 ipv4:192.0.2.10 -all"]));
    assert_ne!(plain.json["cause"], "open-record", "{}", plain.text);
}

/// A message that began on the machine of the receiver names no address, and says where to look.
#[test]
fn a_message_that_began_there_says_where_to_look() {
    let case = stranger("(qmail 4 invoked by uid 89)", OWN);
    let shown = show(&case);
    assert_eq!(shown.code, Some(3), "{}", shown.text);
    assert!(
        shown.text.contains(
            "find the line that your own server wrote then, and give its address with --client"
        ),
        "{}",
        shown.text
    );
    assert!(
        !shown.text.contains("It can be 192.0.2.10"),
        "{}",
        shown.text
    );
}

/// A user or program on the machine can have written the line that the text points to.
#[test]
fn the_text_about_a_local_start_warns_about_the_line_below() {
    let shown = show(&stranger(
        "by mx.receiver.example (Postfix, from userid 33) id 1",
        OWN,
    ));
    assert_eq!(shown.code, Some(3), "{}", shown.text);
    assert!(
        shown
            .text
            .contains("can have written such a line too: compare it with the log"),
        "{}",
        shown.text
    );
}

/// A line without `from` that says nothing about a local start does not get the text about one.
#[test]
fn a_line_without_a_sender_does_not_say_that_the_message_began_there() {
    let shown = show(&stranger("by mx.other.example with SMTP id 5", OWN));
    assert_eq!(shown.code, Some(3), "{}", shown.text);
    assert!(!shown.text.contains("began on a machine"), "{}", shown.text);
}

/// Too many lookups, and open: the record is called open all the same.
#[test]
fn a_record_with_too_many_lookups_that_is_open_is_called_open() {
    let mut terms = String::new();
    for number in 1..=12 {
        write!(terms, " a:h{number}.shop.example").unwrap();
    }
    let shown = show(&evil("").record(SPF, &[&format!("v=spf1{terms} +all")]));
    assert_eq!(shown.json["cause"], "open-record", "{}", shown.text);
    assert_eq!(shown.code, Some(1));
}

/// An open record of a domain that does not count for From says nothing about From.
#[test]
fn an_open_record_of_another_domain_is_not_the_cause() {
    let mut case = evil("").record("other.example", &["v=spf1 +all"]);
    case.message = case
        .message
        .replace("<bounce@shop.example>", "<bounce@other.example>");
    let shown = show(&case);
    assert_ne!(shown.json["cause"], "open-record", "{}", shown.text);
}
