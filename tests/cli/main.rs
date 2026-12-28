mod documents;
mod explain;
mod forged;
mod hostile;
mod live;
mod program;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use jiff::Timestamp;
use mailwhy::dns::Remembered;
use mailwhy::dns::recorded::Recorded;
use mailwhy::message::Message;
use mailwhy::report::{Options, Report, report};
use mailwhy::route::Given;
use tempfile::TempDir;

pub(crate) fn file(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/messages")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// A message and the DNS around it, of which a test changes one thing.
#[derive(Clone)]
pub(crate) struct Case {
    pub(crate) message: String,
    pub(crate) dns: String,
}

impl Case {
    pub(crate) fn new(message: &str) -> Self {
        Self {
            message: file(message),
            dns: file("names.dns"),
        }
    }

    #[must_use]
    pub(crate) fn message(mut self, from: &str, to: &str) -> Self {
        assert!(self.message.contains(from), "{from}");
        self.message = self.message.replacen(from, to, 1);
        self
    }

    /// Replaces the TXT records at a name. An empty list takes them away.
    #[must_use]
    pub(crate) fn record(mut self, name: &str, values: &[&str]) -> Self {
        let start = format!("{name} TXT ");
        let mut lines: Vec<String> = self
            .dns
            .lines()
            .filter(|line| !line.starts_with(&start))
            .map(ToOwned::to_owned)
            .collect();
        lines.extend(values.iter().map(|value| format!("{start}{value}")));
        self.dns = lines.join("\n") + "\n";
        self
    }

    pub(crate) fn text_at(&self, name: &str) -> String {
        let start = format!("{name} TXT ");
        let found = self.dns.lines().find_map(|line| line.strip_prefix(&start));
        found.expect("a record").to_owned()
    }

    /// The report one day after the message arrived.
    pub(crate) fn report(&self) -> Report {
        Self::try_report(self.message.as_bytes(), self.dns.as_bytes()).expect("a message and names")
    }

    /// The same, or nothing when one of the two is refused.
    pub(crate) fn try_report(message: &[u8], dns: &[u8]) -> Option<Report> {
        let options = Options {
            given: Given::default(),
            reveal: false,
            recorded: false,
            now: "2025-12-02T10:00:00Z".parse::<Timestamp>().expect("a time"),
        };
        let message = Message::parse(message).ok()?;
        let dns = Recorded::parse(dns).ok()?;
        Some(report(&message, &options, &Remembered::new(dns)))
    }

    pub(crate) fn run(&self, arguments: &[&str]) -> Output {
        let directory = TempDir::new().expect("a directory");
        let path = |name: &str| directory.path().join(name).display().to_string();
        fs::write(path("message.eml"), &self.message).expect("a file");
        fs::write(path("names.dns"), &self.dns).expect("a file");
        let (message, names) = (path("message.eml"), path("names.dns"));
        run(&[&[message.as_str(), "--dns", names.as_str()], arguments].concat())
    }
}

pub(crate) fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mailwhy"))
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .expect("the program starts")
}

pub(crate) fn out(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("text")
}

pub(crate) fn err(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("text")
}
