use super::*;

#[test]
fn corrects_the_mistakes_that_people_make() {
    for (wrong, right) in [
        ("v=spf1 ipv4:192.0.2.1 -all", "v=spf1 ip4:192.0.2.1 -all"),
        (
            "v=spf1 ip4=192.0.2.1/24 -all",
            "v=spf1 ip4:192.0.2.1/24 -all",
        ),
        ("v=spf1 ip4: 192.0.2.1 -all", "v=spf1 ip4:192.0.2.1 -all"),
        (
            "v=spf1 ip6: 2001:db8::/32 mx :a.example -all",
            "v=spf1 ip6:2001:db8::/32 mx:a.example -all",
        ),
        (
            "v=spf1 mx: include:a.example -all",
            "v=spf1 mx include:a.example -all",
        ),
        ("v=spf1 a= mx -all", "v=spf1 a mx -all"),
        ("v=spf1 ip4:2001:db8::1 -all", "v=spf1 ip6:2001:db8::1 -all"),
        ("v=spf1 192.0.2.1 ~all", "v=spf1 ip4:192.0.2.1 ~all"),
        (
            "v=spf1 ip4:mail.a.example -all",
            "v=spf1 a:mail.a.example -all",
        ),
        (
            "v=spf1 includes:a.example -all",
            "v=spf1 include:a.example -all",
        ),
        (
            "v=spf1 include=a.example \u{2013}all",
            "v=spf1 include:a.example -all",
        ),
        ("v=spf1, mx, all-", "v=spf1 mx -all"),
        ("v=spf1; mx; -all.", "v=spf1 mx -all"),
        ("\"v=spf1 mx -all\"", "v=spf1 mx -all"),
        (
            " spf1 mx redirect:a.example",
            "v=spf1 mx redirect=a.example",
        ),
        ("v=spf1 mx mx -all", "v=spf1 mx -all"),
    ] {
        assert_eq!(repaired(wrong).as_deref(), Some(right), "{wrong}");
    }
    for unclear in [
        "v=spf1 something:else -all",
        "v=spf1 ip4:192.0.2 -all",
        "v=spf1 include: mx -all",
        "no record",
    ] {
        assert_eq!(repaired(unclear), None, "{unclear}");
    }
}

#[test]
fn puts_records_together_without_a_loss() {
    let merge =
        |records: &[&str]| merged(&records.iter().map(ToString::to_string).collect::<Vec<_>>());
    for (records, right) in [
        (
            &["v=spf1 mx -all", "v=spf1 a ~all"][..],
            Some("v=spf1 mx a ~all"),
        ),
        (
            &["v=spf1 mx a -all", "v=spf1 a ip4:192.0.2.1 -all"],
            Some("v=spf1 mx a ip4:192.0.2.1 -all"),
        ),
        (
            &["v=spf1 mx ?all", "v=spf1 a -all"],
            Some("v=spf1 mx a ?all"),
        ),
        (&["v=spf1 mx", "v=spf1 a -all"], Some("v=spf1 mx a ?all")),
        (
            &["v=spf1 -a -all", "v=spf1 -a -all"],
            Some("v=spf1 -a -all"),
        ),
        (&["v=spf1 mx -all", "v=spf1 -a ~all"], None),
        (&["v=spf1 mx -all", "v=spf1 redirect=a.example"], None),
        (&["v=spf1 mx -all", "v=spf1 +all"], None),
        (&["v=spf1 mx -all", "v=spf1 a:x"], None),
    ] {
        assert_eq!(merge(records).as_deref(), right, "{records:?}");
    }
}

#[test]
fn takes_out_a_name_that_is_gone() {
    let without = |record| without(record, "gone.example");
    assert_eq!(
        without("v=spf1 mx include:Gone.example. -all").as_deref(),
        Some("v=spf1 mx -all")
    );
    assert_eq!(
        without("v=spf1 mx redirect=gone.example").as_deref(),
        Some("v=spf1 mx ~all")
    );
    assert_eq!(without("v=spf1 mx include:%{d}.example -all"), None);
}

#[test]
fn adds_a_term_before_the_end() {
    let first = |record: &str| with(record, "mx").remove(0);
    assert_eq!(first("v=spf1  a -all"), "v=spf1 a mx -all");
    assert_eq!(
        first("v=spf1 a redirect=b.example"),
        "v=spf1 a mx redirect=b.example"
    );
    assert_eq!(first("v=spf1 a"), "v=spf1 a mx");
    assert_eq!(with("v=spf1 -a -all", "mx")[1], "v=spf1 mx -a -all");
}

/// An `include` costs a lookup. With ten in the record already, only the address fits.
#[test]
fn does_not_pass_the_limit_of_lookups() {
    let run = |lookups: usize| {
        let hosts: Vec<String> = (0..lookups)
            .map(|host| format!("a:h{host}.a.example"))
            .collect();
        let addresses: Vec<String> = (0..lookups)
            .map(|host| format!("h{host}.a.example A 198.51.100.1"))
            .collect();
        let record = format!("v=spf1 {} -all", hosts.join(" "));
        let zone = format!(
            "* !nxdomain\na.example TXT {record}\n{}\n\
             _spf.google.com TXT v=spf1 ip4:192.0.2.0/24 ~all",
            addresses.join("\n")
        );
        let dns = crate::dns::recorded::Recorded::parse(zone.as_bytes()).unwrap();
        let client = "192.0.2.1".parse().unwrap();
        let sender = spf::Sender {
            address: client,
            helo: Some("x"),
            local: None,
            domain: "a.example",
        };
        let border = Border {
            host: Some("m.google.com".into()),
            ..Border::default()
        };
        let drafts = drafts(&spf::check(&sender, &dns), client, &border, &dns);
        drafts
            .into_iter()
            .map(|draft| draft.text)
            .collect::<Vec<_>>()
    };
    assert!(
        run(9)
            .iter()
            .any(|text| text.contains("include:_spf.google.com"))
    );
    assert!(
        !run(10)
            .iter()
            .any(|text| text.contains("include:_spf.google.com"))
    );
    assert!(run(10).iter().any(|text| text.contains("ip4:192.0.2.1")));
}

#[test]
fn no_draft_lets_everybody_send() {
    for record in [
        "v=spf1 ipv4:192.0.2.1 +all",
        "v=spf1 ip4=0.0.0.0/0 -all",
        "v=spf1 include:x.example all",
    ] {
        let zone = format!("* !nxdomain\na.example TXT {record}");
        let dns = crate::dns::recorded::Recorded::parse(zone.as_bytes()).unwrap();
        let client = "192.0.2.1".parse().unwrap();
        let sender = spf::Sender {
            address: client,
            helo: Some("x"),
            local: None,
            domain: "a.example",
        };
        for draft in drafts(&spf::check(&sender, &dns), client, &Border::default(), &dns) {
            assert!(
                !spf::allows_everybody("a.example", &draft.text, &dns),
                "{}",
                draft.text
            );
        }
    }
}
