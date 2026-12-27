use std::io::Write;
use std::process::{Command, Stdio};

use super::{Case, err, file, out, run};

const NAMES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/messages/names.dns");

#[test]
fn reads_standard_input() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mailwhy"))
        .args(["--dns", NAMES, "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(file("own.eml").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(out(&output).contains("shop.example is proven"));
}

#[test]
fn a_reader_that_leaves_is_no_error() {
    let message = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/messages/provider.eml");
    let mut child = Command::new(env!("CARGO_BIN_EXE_mailwhy"))
        .args(["--dns", NAMES, message])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!((output.status.code(), err(&output).as_str()), (Some(1), ""));
}

#[test]
fn wrong_usage_is_told() {
    for (arguments, message) in [
        (&[][..], "required"),
        (&["--nope"], "--nope"),
        (&["a.eml", "b.eml"], "b.eml"),
        (&["a.eml", "--domain", "a.example"], "--domain"),
        (&["a.eml", "--client", "here"], "here"),
        (&["a.eml", "--sender", "nobody"], "not an address"),
        (&["--domain", "a b"], "not a domain name"),
        (
            &["--domain", "a.example", "--client", "192.0.2.1"],
            "--client",
        ),
        (
            &["a.eml", "--server", "dns.example"],
            "not an address such as",
        ),
        (&["a.eml", "--dns", "x", "--save-dns", "y"], "--save-dns"),
        (&["--man", "--json"], "--man"),
    ] {
        let output = run(arguments);
        assert_eq!(
            (output.status.code(), out(&output).as_str()),
            (Some(2), ""),
            "{arguments:?}"
        );
        assert!(
            err(&output).contains(message),
            "{arguments:?}: {}",
            err(&output)
        );
    }
}

#[test]
fn files_that_cannot_be_read_are_named() {
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name).display().to_string();
    std::fs::write(path("text"), "hello\n").unwrap();
    std::fs::write(path("names"), "a.example\n").unwrap();
    std::fs::write(path("good"), "From: a@b.example\n\n").unwrap();
    for (arguments, message) in [
        (vec![path("gone")], "gone"),
        (vec![directory.path().display().to_string()], ""),
        (vec![path("text")], "does not start with the fields"),
        (vec![path("good"), "--dns".into(), path("names")], "line 1"),
        (vec![path("good"), "--dns".into(), path("gone")], "gone"),
        (
            vec![path("good"), "--save-dns".into(), path("names")],
            "names",
        ),
    ] {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let output = run(&arguments);
        assert_eq!(
            (output.status.code(), out(&output).as_str()),
            (Some(3), ""),
            "{arguments:?}"
        );
        assert!(err(&output).starts_with("mailwhy: "), "{}", err(&output));
        assert!(err(&output).contains(message), "{}", err(&output));
    }
    assert_eq!(
        std::fs::read_to_string(path("names")).unwrap(),
        "a.example\n"
    );
}

#[test]
fn what_the_user_gives_counts() {
    let case = Case::new("unsigned.eml");
    let code = |arguments: &[&str]| case.run(arguments).status.code();
    assert_eq!(code(&[]), Some(0));
    assert_eq!(code(&["--client", "192.0.2.11"]), Some(1));
    assert_eq!(code(&["--sender", "x@other.example"]), Some(1));
    assert_eq!(code(&["--sender", "<>"]), Some(1));
    assert_eq!(code(&["--sender", "<>", "--helo", "shop.example"]), Some(0));
    let asks =
        Case::new("unsigned.eml").record("shop.example", &["v=spf1 exists:%{l}.shop.example -all"]);
    assert_eq!(asks.run(&[]).status.code(), Some(3));
    assert_eq!(asks.run(&["--reveal-sender"]).status.code(), Some(1));
}

#[test]
fn shows_the_records_of_a_domain() {
    let directory = tempfile::tempdir().unwrap();
    let names = directory.path().join("names").display().to_string();
    let show = |dns: &str| {
        std::fs::write(&names, format!("* !nxdomain\n{dns}")).unwrap();
        let output = run(&["--domain", "Shop.example", "--dns", &names]);
        let json = run(&["--domain", "shop.example", "--dns", &names, "--json"]);
        assert_eq!(json.status, output.status);
        let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        let words = [
            &value["result"],
            &value["spf"]["result"],
            &value["dmarc"]["result"],
        ]
        .map(|word| word.as_str().unwrap().to_owned());
        (out(&output), output.status.code(), words)
    };
    let good = "shop.example TXT v=spf1 include:list.example ip4:192.0.2.1 -all\n\
                list.example TXT v=spf1 a -all\n_dmarc.shop.example TXT v=DMARC1; p=reject\n";
    let (text, code, words) = show(good);
    insta::assert_snapshot!("domain", text);
    assert_eq!(
        (code, words),
        (Some(0), ["pass", "found", "found"].map(str::to_owned))
    );
    let two = "_dmarc.shop.example TXT v=DMARC1; p=none\n_dmarc.shop.example TXT v=DMARC1";
    for (dns, code, words) in [
        ("", 0, ["pass", "none", "none"]),
        ("shop.example TXT v=spf1 a:x", 1, ["fail", "wrong", "none"]),
        (
            "shop.example TXT v=spf1 a\nshop.example TXT v=spf1 mx",
            1,
            ["fail", "wrong", "none"],
        ),
        (
            "_dmarc.shop.example TXT v=DMARC1; p=x",
            1,
            ["fail", "none", "wrong"],
        ),
        (two, 1, ["fail", "none", "wrong"]),
        (
            "shop.example TXT !timeout",
            3,
            ["unknown", "unknown", "none"],
        ),
        (
            "_dmarc.shop.example TXT !servfail",
            3,
            ["unknown", "none", "unknown"],
        ),
    ] {
        let (text, found, found_words) = show(dns);
        assert_eq!(
            (found, found_words),
            (Some(code), words.map(str::to_owned)),
            "{text}"
        );
    }
}

#[test]
fn help_names_everything() {
    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    insta::assert_snapshot!("help", out(&help).replace("mailwhy.exe", "mailwhy"));
    assert_eq!(out(&run(&["-h"])).lines().next(), out(&help).lines().next());
    assert_eq!(
        out(&run(&["--version"])),
        format!("mailwhy {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(out(&run(&["--man"])).contains(".TH mailwhy"));
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        assert!(
            out(&run(&["--completions", shell])).contains("save-dns"),
            "{shell}"
        );
    }
}
