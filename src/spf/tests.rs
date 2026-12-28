use super::*;
use crate::dns::recorded::Recorded;

fn run(zone: &str, address: &str) -> Checked {
    let dns = Recorded::parse(format!("* !nxdomain\n{zone}").as_bytes()).unwrap();
    let sender = Sender {
        address: address.parse().unwrap(),
        helo: Some("helo.example"),
        local: None,
        domain: "a.example",
    };
    check(&sender, &dns)
}

fn outcome(zone: &str) -> Outcome {
    run(zone, "192.0.2.1").outcome
}

#[test]
fn follows_the_order_of_the_terms() {
    let zone = "a.example TXT v=spf1 -ip4:192.0.2.1 ip4:192.0.2.0/24 ?all";
    assert_eq!(run(zone, "192.0.2.1").outcome, Outcome::Fail);
    let checked = run(zone, "192.0.2.2");
    assert_eq!(checked.outcome, Outcome::Pass);
    assert_eq!(checked.term.as_deref(), Some("ip4:192.0.2.0/24"));
    assert_eq!(run(zone, "192.0.3.2").outcome, Outcome::Neutral);
    assert_eq!(run(zone, "2001:db8::1").outcome, Outcome::Neutral);
}

#[test]
fn has_no_opinion_without_a_record() {
    assert_eq!(outcome(""), Outcome::None);
    assert_eq!(outcome("a.example TXT something else"), Outcome::None);
    assert_eq!(outcome("a.example TXT v=spf1"), Outcome::Neutral);
}

#[test]
fn an_include_only_counts_when_it_passes() {
    let zone = "a.example TXT v=spf1 include:b.example ~all\nb.example TXT v=spf1 ";
    assert_eq!(outcome(&format!("{zone}ip4:192.0.2.1 -all")), Outcome::Pass);
    assert_eq!(outcome(&format!("{zone}-all")), Outcome::SoftFail);
    let checked = run("a.example TXT v=spf1 include:b.example ~all", "192.0.2.1");
    assert_eq!(checked.outcome, Outcome::PermError);
    let (domain, target) = ("a.example".into(), "b.example".into());
    assert_eq!(checked.problem, Some(Problem::NoRecord { domain, target }));
}

#[test]
fn a_redirect_replaces_the_result() {
    let zone = "a.example TXT v=spf1 redirect=b.example\nb.example TXT v=spf1 -all";
    let checked = run(zone, "192.0.2.1");
    assert_eq!(checked.outcome, Outcome::Fail);
    assert_eq!(checked.term.as_deref(), Some("redirect=b.example"));
    assert_eq!(
        outcome("a.example TXT v=spf1 redirect=b.example"),
        Outcome::PermError
    );
}

#[test]
fn compares_with_hosts() {
    let zone = "a.example TXT v=spf1 a:h.example/24 mx -all\na.example MX 10 m.example.\n\
                h.example A 192.0.2.77\nm.example A 198.51.100.1\nm.example AAAA 2001:db8::1";
    assert_eq!(
        run(zone, "192.0.2.1").term.as_deref(),
        Some("a:h.example/24")
    );
    assert_eq!(run(zone, "198.51.100.1").term.as_deref(), Some("mx"));
    assert_eq!(run(zone, "2001:db8::1").term.as_deref(), Some("mx"));
    assert_eq!(run(zone, "198.51.100.2").outcome, Outcome::Fail);
}

#[test]
fn a_host_name_has_to_lead_back() {
    let zone = "a.example TXT v=spf1 ptr -all\n1.2.0.192.in-addr.arpa PTR x.a.example.\n\
                2.2.0.192.in-addr.arpa PTR x.a.example.\nx.a.example A 192.0.2.1";
    assert_eq!(run(zone, "192.0.2.1").outcome, Outcome::Pass);
    assert_eq!(run(zone, "192.0.2.2").outcome, Outcome::Fail);
}

#[test]
fn stops_at_the_eleventh_lookup() {
    let terms = |count| {
        let names: Vec<String> = (0..count)
            .map(|number| format!("a:h{number}.example"))
            .collect();
        let hosts: Vec<String> = (0..count)
            .map(|number| format!("h{number}.example A 198.51.100.1"))
            .collect();
        format!(
            "a.example TXT v=spf1 {} ip4:192.0.2.1 -all\n{}",
            names.join(" "),
            hosts.join("\n")
        )
    };
    assert_eq!(outcome(&terms(10)), Outcome::Pass);
    let checked = run(&terms(11), "192.0.2.1");
    assert_eq!(checked.outcome, Outcome::PermError);
    assert_eq!(checked.problem, Some(Problem::TooManyLookups));
}

#[test]
fn stops_at_the_third_empty_answer() {
    let two = "a.example TXT v=spf1 a:x.example mx:y.example ip4:192.0.2.1 -all";
    assert_eq!(outcome(two), Outcome::Pass);
    let three = "a.example TXT v=spf1 a:x.example mx:y.example exists:z.example ip4:192.0.2.1 -all";
    assert_eq!(run(three, "192.0.2.1").problem, Some(Problem::TooManyVoids));
}

#[test]
fn a_loop_ends() {
    let zone = "a.example TXT v=spf1 include:a.example -all";
    assert_eq!(
        run(zone, "192.0.2.1").problem,
        Some(Problem::TooManyLookups)
    );
}

#[test]
fn says_what_it_could_not_find_out() {
    let checked = run("a.example TXT !timeout", "192.0.2.1");
    assert_eq!(checked.outcome, Outcome::Unknown);
    let checked = run(
        "a.example TXT v=spf1 include:b.example -all\nb.example TXT !servfail",
        "192.0.2.1",
    );
    assert_eq!(checked.outcome, Outcome::Unknown);
    let checked = run(
        "a.example TXT v=spf1 exists:%{l}.a.example -all",
        "192.0.2.1",
    );
    assert_eq!(checked.outcome, Outcome::Unknown);
    assert_eq!(
        checked.problem,
        Some(Problem::Private {
            domain: "a.example".into()
        })
    );
}

#[test]
fn two_records_are_one_too_many() {
    let checked = run(
        "a.example TXT v=spf1 a\na.example TXT v=spf1 mx",
        "192.0.2.1",
    );
    assert_eq!(checked.outcome, Outcome::PermError);
    assert!(
        matches!(checked.problem, Some(Problem::SeveralRecords { records, .. }) if records.len() == 2)
    );
}

#[test]
fn refuses_too_many_mail_servers() {
    let hosts: Vec<String> = (0..11)
        .map(|number| format!("a.example MX {number} m{number}.example."))
        .collect();
    let zone = hosts.join(
        "
",
    );
    let checked = run(
        &format!("a.example TXT v=spf1 mx -all\n{zone}"),
        "192.0.2.1",
    );
    assert_eq!(
        checked.problem,
        Some(Problem::TooManyHosts {
            name: "a.example".into()
        })
    );
}

#[test]
fn counts_what_a_record_costs() {
    let zone = "* !nxdomain\na.example A 192.0.2.1\nb.example A 192.0.2.1\nb.example MX 1 b.example.\n\
                b.example TXT v=spf1 a mx include:c.example -all\n\
                c.example TXT v=spf1 ip4:192.0.2.1 -all";
    let dns = Recorded::parse(zone.as_bytes()).unwrap();
    let counted = cost(
        "a.example",
        "v=spf1 a include:b.example ip4:192.0.2.1 -all mx",
        &dns,
    );
    assert_eq!(counted.lookups, 5);
    assert_eq!(
        counted.terms,
        [("a".into(), 1), ("include:b.example".into(), 4)]
    );
    assert_eq!(counted.problem, None);
    let counted = cost(
        "a.example",
        "v=spf1 include:gone.example redirect=b.example",
        &dns,
    );
    assert_eq!(counted.lookups, 5);
    assert_eq!(counted.terms[1], ("redirect=b.example".into(), 4));
    assert!(matches!(counted.problem, Some(Problem::NoRecord { .. })));
    let many = format!("v=spf1 {}-all", "a:x.example ".repeat(11));
    assert_eq!(
        cost("a.example", &many, &dns).problem,
        Some(Problem::TooManyLookups)
    );
}

#[test]
fn a_macro_can_stand_for_the_name_of_the_client() {
    let zone = "a.example TXT v=spf1 exists:%{p}.x.example -all\n\
                1.2.0.192.in-addr.arpa PTR b.example.\n1.2.0.192.in-addr.arpa PTR m.a.example.\n\
                b.example A 192.0.2.1\nm.a.example A 192.0.2.1\n";
    assert_eq!(
        outcome(&format!("{zone}m.a.example.x.example A 127.0.0.2")),
        Outcome::Pass
    );
    assert_eq!(
        outcome(&format!("{zone}b.example.x.example A 127.0.0.2")),
        Outcome::Fail
    );
    let nameless = "a.example TXT v=spf1 exists:%{p}.x.example -all\nunknown.x.example A 127.0.0.2";
    assert_eq!(outcome(nameless), Outcome::Pass);
}

#[test]
fn knows_a_record_that_lets_everybody_send() {
    let names = "* !nxdomain\nopen.example TXT v=spf1 a +all\nhalf.example TXT v=spf1 ip4:0.0.0.0/1 -all\n\
                 closed.example TXT v=spf1 ip4:192.0.2.0/24 -all\nh.example A 192.0.2.1";
    let dns = Recorded::parse(names.as_bytes()).unwrap();
    let everybody = |terms: &str| allows_everybody("a.example", &format!("v=spf1 {terms}"), &dns);
    for open in [
        "+all",
        "all",
        "-ip4:192.0.2.1 all",
        "ip4:0.0.0.0/0 -all",
        "ip6:::/0 -all",
        "a:h.example/0 -all",
        "mx:h.example//0 -all",
        "ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all",
        "ip6:2000::/3 -all",
        "ip4:10.0.0.0/6 ip4:20.0.0.0/6 ip4:40.0.0.0/6 -all",
        "ip6:2000::/4 ip6:3000::/4 -all",
        "include:open.example -all",
        "include:half.example ip4:128.0.0.0/1 ~all",
        "redirect=open.example",
        "exists:h.example -all",
    ] {
        assert!(everybody(open), "{open}");
    }
    for closed in [
        "-all",
        "~all",
        "?all",
        "ip4:192.0.2.0/24 ip4:192.0.2.0/24 -all",
        "ip4:203.0.0.0/8 -all",
        "ip4:8.0.0.0/6 ip4:8.0.0.0/6 ip4:8.0.0.0/7 ip4:8.0.0.0/6 -all",
        "ip6:2001:db8::/32 -all",
        "-ip4:0.0.0.0/0 all:x",
        "a:h.example/24 -all",
        "?include:open.example -all",
        "include:closed.example -all",
        "exists:%{i}.h.example -all",
        "exists:gone.example -all",
        "-all redirect=open.example",
    ] {
        assert!(!everybody(closed), "{closed}");
    }
}

#[test]
fn names_the_hosts_that_are_gone() {
    let dns = Recorded::parse(b"* !nxdomain\nh.example A 192.0.2.1").unwrap();
    let two = cost(
        "a.example",
        "v=spf1 a:h.example a:x.example mx:y.example -all",
        &dns,
    );
    assert_eq!((two.gone.len(), two.problem), (2, None));
    let three = cost("a.example", "v=spf1 a a:x.example mx:y.example -all", &dns);
    assert_eq!(three.gone, ["a.example", "x.example", "y.example"]);
    assert_eq!(three.problem, Some(Problem::TooManyVoids));
}
