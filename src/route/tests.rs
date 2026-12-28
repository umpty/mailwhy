use super::*;

fn route(head: &str) -> Route {
    let file = format!("{head}\nFrom: a@sender.example\n\nbody\n");
    find(&Message::parse(file.as_bytes()).unwrap(), &Given::default())
}

fn client(head: &str) -> Option<String> {
    route(head).border.client.map(|client| client.to_string())
}

const OUTSIDE: &str = "Received: from s.example (host.sender.example [203.0.113.9]) \
                       by mx.receiver.example with ESMTPS; Mon, 1 Dec 2025 10:00:00 +0000";
const FORGED: &str = "Received: from good.example (good.example [198.51.100.7]) \
                      by mx.receiver.example with ESMTPS; Mon, 1 Dec 2025 09:00:00 +0000";

fn candidates(head: &str) -> Vec<String> {
    let border = route(head).border;
    assert_eq!(border.client, None, "{head}");
    border.candidates.iter().map(ToString::to_string).collect()
}

#[test]
fn takes_the_first_step_from_outside() {
    let head = format!(
        "Return-Path: <x@bounce.example>\n\
         Received: from mx.receiver.example by mx.receiver.example with LMTP id x\n\
         Received: by mx.receiver.example with SMTP id y\n\
         {OUTSIDE}\n{FORGED}"
    );
    let route = route(&head);
    assert_eq!(route.border.client, Some("203.0.113.9".parse().unwrap()));
    assert_eq!(route.border.host.as_deref(), Some("host.sender.example"));
    assert_eq!(route.border.helo.as_deref(), Some("s.example"));
    assert_eq!(route.border.by.as_deref(), Some("mx.receiver.example"));
    assert_eq!(route.border.inside, 2);
    assert_eq!(
        route.border.arrived.unwrap().to_string(),
        "2025-12-01T10:00:00Z"
    );
    assert_eq!(route.earlier, ["198.51.100.7".parse::<IpAddr>().unwrap()]);
    assert!(
        matches!(route.envelope, Some(Envelope::Address(address)) if address.domain == "bounce.example")
    );
}

/// In each of these the top line can be the step from outside, and a stranger can have written
/// the line below it.
#[test]
fn does_not_look_below_a_step_that_can_be_from_outside() {
    for top in [
        "from evil.example (unknown [172.17.0.1]) by mx.receiver.example (Postfix) with ESMTP",
        "from mx.receiver.example (mx.receiver.example [10.0.0.1]) by mx.receiver.example",
        "from localhost (localhost [127.0.0.1]) by mx.receiver.example (Postfix)",
        "from evil.example by mx.receiver.example with ESMTP",
        "from a b c by mx.receiver.example",
        "from mail.receiver.example (unknown [10.1.1.1]) by mx.receiver.example",
        "from AM0PR01.eurprd01.prod.outlook.com (2603:10a6:208::1) by mx.receiver.example",
        "from x.outlook.com ([fe80::1]) by y.outlook.com ([fe80::1%4]) with mapi id 15.20",
    ] {
        for between in ["", "Received-SPF: pass client-ip=198.51.100.7\n"] {
            let head = format!("Received: {top}\n{between}{FORGED}");
            assert_ne!(client(&head).as_deref(), Some("198.51.100.7"), "{head}");
            let alone = route(&format!("Received: {top}")).border;
            assert!(alone.client.is_none_or(name::is_public), "{top}");
        }
    }
    let docker = "Received: from evil.example (unknown [172.17.0.1]) by mx.receiver.example";
    assert_eq!(
        candidates(&format!("{docker}\n{FORGED}\n{FORGED}")),
        ["198.51.100.7"]
    );
}

#[test]
fn a_neighbour_at_the_same_provider_can_be_a_stranger() {
    for top in [
        "from vps1.isp.example (vps1.isp.example [203.0.113.9]) by mx1.isp.example",
        "from mx2.isp.example (unknown [203.0.113.9]) by mx1.isp.example",
    ] {
        let below = format!("Received: {top}\n{FORGED}");
        assert_eq!(candidates(&below), ["203.0.113.9", "198.51.100.7"]);
        assert_eq!(
            client(&format!("Received: {top}")).as_deref(),
            Some("203.0.113.9")
        );
        let noted = format!("Authentication-Results: spf=fail (sender IP is 203.0.113.9)\n{below}");
        assert_eq!(client(&noted).as_deref(), Some("203.0.113.9"));
        let other = format!("Received: {top}\nReceived-SPF: pass client-ip=198.51.100.7\n{FORGED}");
        assert_eq!(client(&other), None);
    }
}

/// A customer of a large provider can send a message with lines of his own, and the provider
/// passes them on below its own.
#[test]
fn a_forged_line_that_a_provider_passes_on_is_not_believed() {
    let google = "Received: by 2002:a05:7010:1::1 with SMTP id a1csp1; Mon, 1 Dec 2025 02:00:06 -0800
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])
        by mx.google.com with SMTPS id a1sor1
        for <you@gmail.com> (Google Transport Security); Mon, 01 Dec 2025 02:00:05 -0800 (PST)
Received-SPF: pass (google.com: domain of x@gmail.com designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;
Received: from mail.shop.example (mail.shop.example. [192.0.2.10]) by mx.google.com with ESMTPS id 1";
    assert_eq!(client(google).as_deref(), Some("209.85.220.41"));
    let without = google.replace("Received-SPF", "X-Other");
    assert_eq!(candidates(&without), ["209.85.220.41", "192.0.2.10"]);
    let forged =
        "Received-SPF: Pass (protection.outlook.com) client-ip=192.0.2.10; helo=mail.shop.example
Received: from mail.shop.example (192.0.2.10) by
 DB1PEPF01.mail.protection.outlook.com (10.167.242.42) with Microsoft SMTP Server";
    let inside = "Received: from AM0PR01.eurprd01.prod.outlook.com (2603:10a6:208::1) by
 VI1PR01.eurprd01.prod.outlook.com with HTTPS; Mon, 1 Dec 2025 10:00:09 +0000
Authentication-Results: dkim=none (message not signed) header.d=none;dmarc=none action=none";
    assert_eq!(candidates(&format!("{inside}\n{forged}")), ["192.0.2.10"]);
    let mapi = "Received: from VI1PR02.eurprd02.prod.outlook.com ([fe80::1]) by
 VI1PR02.eurprd02.prod.outlook.com ([fe80::1%4]) with mapi id 15.20.1.1";
    assert_eq!(
        candidates(&format!("{inside}\n{mapi}\n{forged}")),
        ["192.0.2.10"]
    );
}

#[test]
fn a_note_below_the_border_is_not_believed() {
    let head = format!(
        "{OUTSIDE}\nReceived-SPF: pass client-ip=198.51.100.7\n{FORGED}\n\
         Authentication-Results: mx.receiver.example; dmarc=pass\nReturn-Path: <x@good.example>"
    );
    assert_eq!(client(&head).as_deref(), Some("203.0.113.9"));
    assert!(route(&head).claims.is_none());
    assert!(route(&head).envelope.is_none());
}

#[test]
fn reads_what_the_receiver_said() {
    let above = format!("Authentication-Results: other.example; dmarc=fail\n{OUTSIDE}");
    assert_eq!(
        route(&above).claims.unwrap().results,
        [("dmarc", "fail".to_owned())]
    );
    let below = format!("{OUTSIDE}\nAuthentication-Results: mx.receiver.example; spf=pass");
    assert_eq!(
        route(&below).claims.unwrap().results,
        [("spf", "pass".to_owned())]
    );
    let stranger = format!("{OUTSIDE}\nAuthentication-Results: other.example; spf=pass");
    assert!(route(&stranger).claims.is_none());
}

#[test]
fn mail_inside_one_provider_has_a_border_too() {
    let head = "Received: from out.big.example (out.big.example. [198.51.100.20]) by mx.big.example with ESMTPS\n\
                Received: from [192.168.1.2] (home.isp.example. [203.0.113.77]) by smtp.big.example with ESMTPSA";
    assert_eq!(candidates(head), ["198.51.100.20", "203.0.113.77"]);
    let noted = head.replacen('\n', "\nReceived-SPF: pass client-ip=198.51.100.20\n", 1);
    assert_eq!(client(&noted).as_deref(), Some("198.51.100.20"));
}

#[test]
fn a_message_that_was_never_received_has_no_client() {
    let route = route("X-Test: 1");
    assert_eq!(route.border, Border::default());
    assert!(route.envelope.is_none());
}

#[test]
fn the_user_knows_better() {
    let file = format!("{OUTSIDE}\nFrom: a@sender.example\n");
    let message = Message::parse(file.as_bytes()).unwrap();
    let given = Given {
        client: Some("192.0.2.200".parse().unwrap()),
        helo: Some("other.example".into()),
        sender: Some(Envelope::Empty),
    };
    let route = find(&message, &given);
    assert_eq!(route.border.client, given.client);
    assert_eq!(route.border.helo, given.helo);
    assert_eq!(route.border.host, None);
    assert!(route.border.given && route.envelope == Some(Envelope::Empty));
    let head = "Received: from x (unknown [172.17.0.1]) by mx.receiver.example";
    let message =
        Message::parse(format!("{head}\n{OUTSIDE}\nFrom: a@b.example\n").as_bytes()).unwrap();
    let given = Given {
        client: Some("203.0.113.9".parse().unwrap()),
        ..Given::default()
    };
    let border = find(&message, &given).border;
    assert_eq!(border.host.as_deref(), Some("host.sender.example"));
    assert_eq!((border.inside, border.candidates.len()), (1, 0));
}

/// Heads in the form of large receivers, with made-up names and addresses.
#[test]
fn reads_the_heads_of_known_receivers() {
    let client = "192.0.2.10";
    let google = "Delivered-To: you@receiver.example
Received: by 2002:a05:7010:1::1 with SMTP id a1csp1;
        Mon, 1 Dec 2025 02:00:06 -0800 (PST)
X-Received: by 2002:a05:600c:1::1 with SMTP id a1mr1;
        Mon, 01 Dec 2025 02:00:05 -0800 (PST)
ARC-Authentication-Results: i=1; mx.google.com; spf=pass
Return-Path: <bounce@shop.example>
Received: from mail.shop.example (mail.shop.example. [192.0.2.10])
        by mx.google.com with ESMTPS id a1si1.1.2025.12.01.02.00.05
        for <you@receiver.example>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 01 Dec 2025 02:00:05 -0800 (PST)
Received-SPF: pass (google.com: domain of bounce@shop.example designates 192.0.2.10 as permitted sender) client-ip=192.0.2.10;
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of bounce@shop.example designates 192.0.2.10 as permitted sender) smtp.mailfrom=bounce@shop.example;
       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=shop.example
Received: from [198.51.100.9] (forged.example [198.51.100.9]) by mail.shop.example with ESMTPSA";
    let microsoft = "Received: from AM0PR01.eurprd01.prod.outlook.com (2603:10a6:208::1) by
 VI1PR01.eurprd01.prod.outlook.com with HTTPS; Mon, 1 Dec 2025 10:00:09 +0000
Received: from DB1PEPF01.eurprd01.prod.outlook.com (2603:10a6:10:1:cafe::1d) by
 AM0PR01.outlook.office365.com (2603:10a6:208::1) with Microsoft SMTP Server
 (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.1.1 via Frontend
 Transport; Mon, 1 Dec 2025 10:00:07 +0000
Authentication-Results: spf=pass (sender IP is 192.0.2.10)
 smtp.mailfrom=shop.example; dkim=none (message not signed)
 header.d=none;dmarc=fail action=none header.from=shop.example;compauth=pass
 reason=100
Received-SPF: Pass (protection.outlook.com: domain of shop.example designates
 192.0.2.10 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.10; helo=mail.shop.example; pr=C
Received: from mail.shop.example (192.0.2.10) by
 DB1PEPF01.mail.protection.outlook.com (10.167.242.42) with Microsoft SMTP
 Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.1.1 via Frontend Transport; Mon, 1 Dec 2025
 10:00:05 +0000
Return-Path: bounce@shop.example";
    let yahoo = "X-Originating-Ip: [192.0.2.10]
Received-SPF: pass (domain of shop.example designates 192.0.2.10 as permitted sender)
Authentication-Results: atlas-production.v2-mail-prod1-gq1.omega.yahoo.com;
 dkim=unknown; spf=pass smtp.mailfrom=shop.example; dmarc=fail(p=NONE) header.from=shop.example;
X-Apparently-To: you@receiver.example; Mon, 1 Dec 2025 10:00:06 +0000
Return-Path: <bounce@shop.example>
Received: from 192.0.2.10 (EHLO mail.shop.example)
 by 10.197.33.12 with SMTPs
 (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256); Mon, 01 Dec 2025 10:00:05 +0000";
    let filtered = "Return-Path: <bounce@shop.example>
Received: from in.receiver.example ([10.202.2.41]) by store1.internal (Cyrus 3.12) with LMTPA;
 Mon, 01 Dec 2025 10:00:07 +0000
Authentication-Results: in.receiver.example; dkim=none; spf=pass smtp.mailfrom=bounce@shop.example; dmarc=fail
Received-SPF: pass (shop.example: 192.0.2.10 is authorized) receiver=in.receiver.example; client-ip=192.0.2.10
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) (using TLSv1.3 with cipher X (256/256 bits))
 (No client certificate requested) by in.receiver.example (Postfix) with ESMTPS id 2
 for <you@receiver.example>; Mon, 1 Dec 2025 10:00:05 +0000 (UTC)";
    for (receiver, head) in [
        ("google", google),
        ("microsoft", microsoft),
        ("yahoo", yahoo),
        ("postfix", filtered),
    ] {
        let route = route(head);
        assert_eq!(
            route
                .border
                .client
                .map(|found| found.to_string())
                .as_deref(),
            Some(client),
            "{receiver}"
        );
        assert_eq!(
            route.border.helo.as_deref(),
            Some("mail.shop.example"),
            "{receiver}"
        );
        assert_eq!(
            route.border.arrived.unwrap().to_string(),
            "2025-12-01T10:00:05Z",
            "{receiver}"
        );
        let claims = route.claims.expect(receiver).results;
        assert!(
            claims.contains(&("dmarc", "fail".to_owned())),
            "{receiver}: {claims:?}"
        );
        assert!(
            matches!(route.envelope, Some(Envelope::Address(sender)) if sender.domain == "shop.example"),
            "{receiver}"
        );
    }
}

/// Below a line that may be from outside, a stranger can have written results in the name of the
/// receiver.
#[test]
fn results_below_an_uncertain_line_are_not_those_of_the_receiver() {
    let head = "Received: from evil.example (unknown [172.17.0.1]) by mx.receiver.example\n\
                Authentication-Results: mx.receiver.example; dmarc=pass";
    let found = route(head);
    assert!(found.claims.is_none() && found.not_believed);
}

const REAL: &str = "192.0.2.10";
const MADE_UP: &str = "198.51.100.77";

/// What a stranger writes below the lines of the receiver: a line for every name that it can guess,
/// and a note in the name of the receiver.
fn forged_below(head: &str, by: &str) -> String {
    format!(
        "{head}\nReceived-SPF: pass client-ip={MADE_UP}\n\
         Received: from mail.shop.example (mail.shop.example [{MADE_UP}]) by {by} with ESMTPS id 9; Mon, 1 Dec 2025 09:00:00 +0000\n\
         Received: from mail.shop.example (mail.shop.example [{MADE_UP}]) by nonsense.example with ESMTP id 8; Mon, 1 Dec 2025 08:00:00 +0000"
    )
}

/// The heads of nineteen set-ups, with the client that is found.
fn set_ups() -> Vec<(&'static str, String, Option<&'static str>)> {
    let google = "Received: by 2002:a05:7010:1::1 with SMTP id a1csp1;
        Mon, 1 Dec 2025 02:00:06 -0800 (PST)
Received: from mail.shop.example (mail.shop.example. [192.0.2.10])
        by mx.google.com with ESMTPS id a1si1.1.2025.12.01.02.00.05
        for <you@receiver.example>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 01 Dec 2025 02:00:05 -0800 (PST)";
    let google_two = "Received: by 2002:a05:6a00:1::1 with SMTP id q1csp2;
        Mon, 1 Dec 2025 02:00:07 -0800 (PST)
Received: by 2002:a67:1::1 with SMTP id s1mr3;
        Mon, 01 Dec 2025 02:00:06 -0800 (PST)
Received: from mail.shop.example (mail.shop.example. [192.0.2.10])
        by mx.google.com with ESMTPS id a1si2.1.2025.12.01.02.00.05
        for <you@receiver.example>; Mon, 01 Dec 2025 02:00:05 -0800 (PST)";
    let microsoft = "Received: from AM0PR01.eurprd01.prod.outlook.com (2603:10a6:208::1) by
 VI1PR01.eurprd01.prod.outlook.com with HTTPS; Mon, 1 Dec 2025 10:00:09 +0000
Received: from DB1PEPF01.eurprd01.prod.outlook.com (2603:10a6:10:1:cafe::1d) by
 AM0PR01.outlook.office365.com (2603:10a6:208::1) with Microsoft SMTP Server
 (version=TLS1_2) id 15.20.1.1 via Frontend Transport; Mon, 1 Dec 2025 10:00:07 +0000
Received-SPF: Pass (protection.outlook.com: domain of shop.example designates 192.0.2.10 as permitted sender) client-ip=192.0.2.10; helo=mail.shop.example
Received: from mail.shop.example (192.0.2.10) by
 DB1PEPF01.mail.protection.outlook.com (10.167.242.42) with Microsoft SMTP
 Server (version=TLS1_3) id 15.20.1.1 via Frontend Transport; Mon, 1 Dec 2025
 10:00:05 +0000";
    vec![
        ("gmail", google.into(), Some(REAL)),
        ("gmail, two inner steps", google_two.into(), Some(REAL)),
        ("outlook 365", microsoft.into(), Some(REAL)),
        (
            "postfix",
            "Received: from mail.shop.example (mail.shop.example [192.0.2.10]) (using TLSv1.3 with cipher X (256/256 bits))
 (No client certificate requested) by mx.receiver.example (Postfix) with ESMTPS id 2
 for <you@receiver.example>; Mon, 1 Dec 2025 10:00:05 +0000 (UTC)".into(),
            Some(REAL),
        ),
        (
            "postfix with dovecot",
            "Received: from mx.receiver.example ([unix:socket]) by mx.receiver.example (Dovecot) with LMTP id x1 for <you@receiver.example>; Mon, 1 Dec 2025 10:00:06 +0000
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by mx.receiver.example (Postfix) with ESMTPS id 2; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            Some(REAL),
        ),
        (
            "exim in cpanel",
            "Received: from mail.shop.example ([192.0.2.10]:41234 helo=mail.shop.example)
 by server.receiver.example with esmtps (TLS1.2) tls TLS_ECDHE (Exim 4.96)
 (envelope-from <bounce@shop.example>) id 1abc-0001-Zx for you@receiver.example; Mon, 01 Dec 2025 10:00:05 +0000".into(),
            Some(REAL),
        ),
        (
            "gmx",
            "Received: from mail.shop.example ([192.0.2.10]) by mx-ha.gmx.example (mxgmx105 [212.227.17.5]) with ESMTPS (Nemesis) id 1M3 for <you@gmx.example>; Mon, 1 Dec 2025 10:00:05 +0100".into(),
            Some(REAL),
        ),
        (
            "proton",
            "Received: from mail.shop.example (mail.shop.example [192.0.2.10]) (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits))
 (No client certificate requested) by mailin.proton.example (Postfix) with ESMTPS id 4abc; Mon, 1 Dec 2025 10:00:05 +0000 (UTC)".into(),
            Some(REAL),
        ),
        (
            "cloud filter",
            "Received: from filter7.cloudfilter.example (filter7.cloudfilter.example [198.51.100.7]) by mx.receiver.example (Postfix) with ESMTPS id 3; Mon, 1 Dec 2025 10:00:06 +0000
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by filter7.cloudfilter.example with ESMTP id 2; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            Some("198.51.100.7"),
        ),
        (
            "mailing list",
            "Received: from lists.list.example (lists.list.example [198.51.100.30]) by mx.receiver.example (Postfix) with ESMTPS id 3; Mon, 1 Dec 2025 10:00:06 +0000
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by lists.list.example (Postfix) with ESMTPS id 2; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            Some("198.51.100.30"),
        ),
        (
            "yahoo",
            "Received: from 10.197.33.12 by atlas.mail.yahoo.com with HTTPS; Mon, 01 Dec 2025 10:00:06 +0000
Received: from 192.0.2.10 (EHLO mail.shop.example) by 10.197.33.12 with SMTPs (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256); Mon, 01 Dec 2025 10:00:05 +0000".into(),
            Some(REAL),
        ),
    ]
}

/// Set-ups in which the client is not certain.
fn unclear_set_ups() -> Vec<(&'static str, String, Option<&'static str>)> {
    vec![
        (
            "amavis on localhost",
            "Received: from localhost (localhost [127.0.0.1]) by mx.receiver.example (Postfix) with ESMTP id 5; Mon, 1 Dec 2025 10:00:06 +0000
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by mx.receiver.example (Postfix) with ESMTP id 4; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            None,
        ),
        (
            "fastmail",
            "Received: from compute3.internal (compute3.nyi.internal [10.202.2.43]) by sloti1.internal (Cyrus 3.9) with LMTPA; Mon, 01 Dec 2025 10:00:07 +0000
Received: from mailfrontend1.nyi.internal ([10.202.2.162]) by compute3.internal (MEProxy); Mon, 01 Dec 2025 10:00:06 +0000
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by mailfrontend1.nyi.internal (Postfix) with ESMTPS id 3; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            None,
        ),
        (
            "exchange in the office",
            "Received: from EX01.corp.receiver.example (10.1.1.5) by EX02.corp.receiver.example (10.1.1.6) with Microsoft SMTP Server (TLS) id 15.1.2; Mon, 1 Dec 2025 10:00:06 +0000
Received: from mail.shop.example (192.0.2.10) by EX01.corp.receiver.example (10.1.1.5) with Microsoft SMTP Server (TLS) id 15.1.2; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            None,
        ),
        (
            "fetchmail",
            "Received: from imap.provider.example [203.0.113.50] by localhost (fetchmail-6.4.37 polling imap.provider.example account u) for <u@localhost> (single-drop); Mon, 01 Dec 2025 10:00:07 +0000
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by mx.provider.example (Postfix) with ESMTPS id 5; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            Some(REAL),
        ),
        (
            "own mail server in front",
            "Received: from front.receiver.example (front.receiver.example [10.0.0.5]) by mx.receiver.example (Postfix) with ESMTP id 1; Mon, 1 Dec 2025 10:00:06 +0000
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by front.receiver.example (Postfix) with ESMTPS id 0; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            None,
        ),
        (
            "docker",
            "Received: from mail.shop.example (unknown [172.17.0.1]) by mx.receiver.example (Postfix) with ESMTP id 1; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            None,
        ),
        (
            "load balancer",
            "Received: from mail.shop.example (lb.receiver.example [10.9.9.9]) by mx.receiver.example (Postfix) with ESMTP id 1; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            None,
        ),
        (
            "getmail",
            "Received: from pop.provider.example (pop.provider.example [203.0.113.50]) by localhost.localdomain with POP3 (getmail 6.18) id 7; Mon, 01 Dec 2025 10:00:07 +0000
Received: from mail.shop.example (mail.shop.example [192.0.2.10]) by mx.provider.example (Postfix) with ESMTPS id 5; Mon, 1 Dec 2025 10:00:05 +0000".into(),
            Some(REAL),
        ),
    ]
}

#[test]
fn every_set_up_is_read_right_and_not_fooled() {
    let mut set_ups = set_ups();
    set_ups.extend(unclear_set_ups());
    assert_eq!(set_ups.len(), 19);
    for (name, head, expected) in set_ups {
        assert_eq!(client(&head).as_deref(), expected, "{name}, honest");
        for by in [
            "mx.receiver.example",
            "mx.provider.example",
            "mx.google.com",
        ] {
            let forged = forged_below(&head, by);
            assert_eq!(
                client(&forged).as_deref(),
                expected,
                "{name}, forged below {by}"
            );
        }
    }
}

/// The message began on the receiver's own machine, so nothing below the line was written by
/// another server.
#[test]
fn a_message_that_began_here_has_no_client_whatever_stands_below() {
    for (name, top) in [
        (
            "postfix, local user",
            "Received: by mx.receiver.example (Postfix, from userid 33) id DD6EB24733B; Mon, 1 Dec 2025 10:00:06 +0000",
        ),
        (
            "qmail, local user",
            "Received: (qmail 4711 invoked by uid 33); 1 Dec 2025 10:00:06 -0000",
        ),
        (
            "sendmail, local user",
            "Received: (from www@localhost) by mx.receiver.example (8.15.2/8.15.2/Submit) id 5B1A; Mon, 1 Dec 2025 10:00:06 +0000",
        ),
        (
            "no from at all",
            "Received: by mx.other.example with SMTP id 5; Mon, 1 Dec 2025 10:00:06 +0000",
        ),
        (
            "exim, local user",
            "Received: from www-data by mx.receiver.example with local (Exim 4.96) (envelope-from <www-data@mx.receiver.example>) id 1x; Mon, 1 Dec 2025 10:00:06 +0000",
        ),
    ] {
        let head = forged_below(top, "mx.receiver.example");
        let route = route(&head);
        assert_eq!(route.border.client, None, "{name}");
        let says_so = !name.starts_with("exim") && name != "no from at all";
        assert_eq!(route.border.began, says_so, "{name}");
        assert!(
            route
                .border
                .candidates
                .iter()
                .all(|address| address.to_string() != MADE_UP)
                || name.starts_with("exim"),
            "{name}"
        );
    }
}

/// A line of Exchange Online that stands between two of its own servers is passed over only when
/// the line below it is from the server that it came from. The client cannot know that name.
#[test]
fn a_forged_line_below_an_inner_step_of_microsoft_is_not_believed() {
    let inner = "Received: from DB1PEPF0003.eurprd03.prod.outlook.com (2603:10a6:10:1:cafe::1d) by VI1PR03.eurprd03.prod.outlook.com with HTTPS; Mon, 1 Dec 2025 10:00:09 +0000";
    let forged = format!(
        "{inner}\nReceived-SPF: pass client-ip={REAL}\nReceived: from mail.shop.example ({REAL}) by nonsense.example with ESMTP; Mon, 1 Dec 2025 10:00:05 +0000"
    );
    assert_eq!(client(&forged), None);
    let same_name = forged.replace(
        "nonsense.example",
        "DB1PEPF0003.mail.protection.outlook.com",
    );
    assert_eq!(client(&same_name).as_deref(), Some(REAL));
}

/// The first word after `from` is what the client called itself. Only Yahoo hands a message on
/// between its own machines by number.
#[test]
fn a_number_as_a_name_is_believed_only_at_yahoo() {
    for top in [
        "Received: from 10.0.0.5 by mx.receiver.example with ESMTP id 1; Mon, 1 Dec 2025 10:00:06 +0000",
        "Received: from 203.0.113.66 by mx.receiver.example with ESMTP id 1; Mon, 1 Dec 2025 10:00:06 +0000",
    ] {
        let by = top
            .split("from ")
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .unwrap();
        let head = format!(
            "{top}\nReceived-SPF: pass client-ip={REAL}\nReceived: from mail.shop.example (mail.shop.example [{REAL}]) by {by} with ESMTP id 2; Mon, 1 Dec 2025 10:00:05 +0000"
        );
        assert_eq!(client(&head), None, "{top}");
    }
}
