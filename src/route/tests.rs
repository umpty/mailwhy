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

#[test]
fn takes_the_first_step_from_outside() {
    let head = format!(
        "Return-Path: <x@bounce.example>\n\
         Received: from mx.receiver.example (localhost [127.0.0.1]) by store.receiver.example\n\
         Received: from mx.receiver.example (mx.receiver.example [198.51.100.1]) by in.receiver.example\n\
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

#[test]
fn a_name_that_the_other_side_gave_itself_does_not_move_the_border() {
    let head = format!(
        "Received: from mail.receiver.example (unknown [203.0.113.9]) by mx.receiver.example\n{FORGED}"
    );
    assert_eq!(client(&head), None);
    let noted = format!("Authentication-Results: spf=fail (sender IP is 203.0.113.9)\n{head}");
    assert_eq!(client(&noted).as_deref(), Some("203.0.113.9"));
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
    assert_eq!(client(head).as_deref(), Some("198.51.100.20"));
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
}
