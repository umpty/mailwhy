use std::net::{SocketAddr, UdpSocket};
use std::thread;

use hickory_resolver::proto::op::{Message, MessageType, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, AAAA, MX, PTR, TXT};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};

use super::{Case, err, file, out, run};

type Reply = (ResponseCode, Vec<RData>);

/// A name server for one test, on a free port of this machine.
fn serve(answer: impl Fn(&str, RecordType) -> Reply + Send + 'static) -> String {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
    let address: SocketAddr = socket.local_addr().expect("an address");
    thread::spawn(move || {
        let mut buffer = [0; 4096];
        while let Ok((length, client)) = socket.recv_from(&mut buffer) {
            let Ok(mut reply) = Message::from_vec(&buffer[..length]) else {
                continue;
            };
            let query = reply.queries[0].clone();
            let name = query.name().to_ascii().to_ascii_lowercase();
            let (code, values) = answer(name.trim_end_matches('.'), query.query_type());
            reply.metadata.message_type = MessageType::Response;
            reply.metadata.recursion_available = true;
            reply.metadata.response_code = code;
            for value in values {
                reply.add_answer(Record::from_rdata(query.name().clone(), 60, value));
            }
            if let Ok(bytes) = reply.to_vec() {
                _ = socket.send_to(&bytes, client);
            }
        }
    });
    address.to_string()
}

fn name(text: &str) -> Name {
    Name::from_ascii(text).expect("a name")
}

/// Answers from the names of the other tests.
fn from_file(dns: &str) -> String {
    let lines: Vec<(String, String, String)> = dns
        .lines()
        .filter(|line| !line.starts_with(['#', '*']))
        .map(|line| {
            let mut words = line.splitn(3, ' ').map(ToOwned::to_owned);
            let mut next = || words.next().expect("a word");
            (next(), next(), next())
        })
        .collect();
    serve(move |asked, kind| {
        let known: Vec<_> = lines.iter().filter(|(name, ..)| name == asked).collect();
        let values = known
            .iter()
            .filter(|(_, found, _)| *found == kind.to_string())
            .map(|(_, _, value)| match kind {
                RecordType::A => RData::A(A(value.parse().expect("an address"))),
                RecordType::AAAA => RData::AAAA(AAAA(value.parse().expect("an address"))),
                RecordType::PTR => RData::PTR(PTR(name(value))),
                RecordType::MX => RData::MX(MX::new(10, name(value))),
                _ => RData::TXT(TXT::try_new(value.as_bytes().chunks(255)).expect("a text")),
            })
            .collect();
        let code = if known.is_empty() {
            ResponseCode::NXDomain
        } else {
            ResponseCode::NoError
        };
        (code, values)
    })
}

#[test]
fn asks_a_name_server_and_records_the_answers() {
    let mut case = Case::new("own.eml").record(
        "shop.example",
        &["v=spf1 mx a:six.shop.example ip4:192.0.2.10 -all"],
    );
    case.dns += "shop.example MX mail.other.example.\nmail.other.example A 198.51.100.1\n\
                 six.shop.example AAAA 2001:db8::1\n";
    let server = from_file(&case.dns);
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name).display().to_string();
    std::fs::write(path("own.eml"), file("own.eml")).unwrap();
    let live = run(&[
        &path("own.eml"),
        "--server",
        &server,
        "--save-dns",
        &path("saved"),
    ]);
    assert_eq!((live.status.code(), err(&live).as_str()), (Some(0), ""));
    assert!(out(&live).contains("by SPF and DKIM of shop.example"));
    let saved = std::fs::read_to_string(path("saved")).unwrap();
    assert!(
        saved.contains("shop.example MX 10 mail.other.example."),
        "{saved}"
    );
    assert!(saved.contains("six.shop.example A !nodata"), "{saved}");
    let again = run(&[&path("own.eml"), "--dns", &path("saved")]);
    assert_eq!(again.status, live.status);
    let found = |output| {
        out(output)
            .split("\nNote")
            .next()
            .expect("a report")
            .to_owned()
    };
    assert_eq!(found(&again), found(&live));
    assert!(out(&live).contains("DNS was asked now"));
    assert!(out(&again).contains("DNS itself was not asked"));
    assert!(!out(&again).contains("DNS was asked now"));
}

#[test]
fn a_name_server_that_refuses_leaves_the_result_open() {
    let server = serve(|_, _| (ResponseCode::ServFail, Vec::new()));
    let output = run(&["--domain", "shop.example", "--server", &server]);
    assert_eq!(output.status.code(), Some(3));
    assert!(
        out(&output).contains("the name server failed"),
        "{}",
        out(&output)
    );
}

#[test]
fn a_name_server_that_never_answers_leaves_the_result_open() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = silent.local_addr().unwrap().to_string();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/messages/own.eml");
    let output = run(&[path, "--server", &server]);
    assert_eq!(output.status.code(), Some(3));
    let shown = out(&output);
    assert!(shown.contains("no name server answered"), "{shown}");
    assert!(
        shown.contains("Not known") && !shown.contains("becomes"),
        "{shown}"
    );
}
