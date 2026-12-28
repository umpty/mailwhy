use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub mod live;
pub mod recorded;

const MOST_QUESTIONS: usize = 400;
const LONGEST: Duration = Duration::from_mins(1);
const MOST_SILENCES: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Text,
    Four,
    Six,
    Exchange,
    Pointer,
    Alias,
}

impl Kind {
    pub const ALL: [Self; 6] = [
        Self::Text,
        Self::Four,
        Self::Six,
        Self::Exchange,
        Self::Pointer,
        Self::Alias,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Text => "TXT",
            Self::Four => "A",
            Self::Six => "AAAA",
            Self::Exchange => "MX",
            Self::Pointer => "PTR",
            Self::Alias => "CNAME",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// The pieces of a TXT record, joined.
    Text(Vec<u8>),
    Address(IpAddr),
    Name(String),
    Exchange(u16, String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No name server answered in time.
    Silence,
    /// A name server answered that it cannot tell.
    Refused(String),
    /// The file with answers does not hold this one.
    NotRecorded,
    /// This message has asked for too many names already, or for too long.
    Limit,
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Silence => formatter.write_str("no name server answered"),
            Self::Refused(reason) => write!(formatter, "the name server failed ({reason})"),
            Self::NotRecorded => formatter.write_str("the file with DNS answers does not have it"),
            Self::Limit => write!(
                formatter,
                "the limit of {MOST_QUESTIONS} questions or {} seconds was reached",
                LONGEST.as_secs()
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Found(Vec<Value>),
    /// The name exists, without a record of this kind.
    NoData,
    /// The name does not exist.
    NoName,
    Failed(Failure),
}

pub trait Dns {
    fn ask(&self, name: &str, kind: Kind) -> Answer;

    /// The TXT records at a name. An empty list when there are none.
    fn texts(&self, name: &str) -> Result<Vec<Vec<u8>>, Failure> {
        match self.ask(name, Kind::Text) {
            Answer::Found(values) => Ok(values
                .into_iter()
                .filter_map(|value| match value {
                    Value::Text(text) => Some(text),
                    _ => None,
                })
                .collect()),
            Answer::NoData | Answer::NoName => Ok(Vec::new()),
            Answer::Failed(failure) => Err(failure),
        }
    }
}

type Answers = BTreeMap<(String, Kind), Answer>;

/// Asks every question once, and not without end.
pub struct Remembered<D> {
    source: D,
    answers: RefCell<Answers>,
    started: Instant,
    silences: Cell<usize>,
    longest: Duration,
}

impl<D: Dns> Remembered<D> {
    pub fn new(source: D) -> Self {
        Self {
            source,
            answers: RefCell::default(),
            started: Instant::now(),
            silences: Cell::new(0),
            longest: LONGEST,
        }
    }

    /// Everything that was asked, in the form that `recorded::Recorded` reads.
    pub fn record(&self) -> String {
        recorded::write(&self.answers.borrow())
    }
}

impl<D: Dns> Dns for Remembered<D> {
    fn ask(&self, name: &str, kind: Kind) -> Answer {
        let question = (name.to_ascii_lowercase(), kind);
        if let Some(answer) = self.answers.borrow().get(&question) {
            return answer.clone();
        }
        if self.silences.get() >= MOST_SILENCES {
            return Answer::Failed(Failure::Silence);
        }
        if self.answers.borrow().len() >= MOST_QUESTIONS || self.started.elapsed() > self.longest {
            return Answer::Failed(Failure::Limit);
        }
        let answer = self.source.ask(&question.0, kind);
        match answer {
            Answer::Failed(Failure::Silence) => self.silences.set(self.silences.get() + 1),
            _ => self.silences.set(0),
        }
        self.answers.borrow_mut().insert(question, answer.clone());
        answer
    }
}

/// The answers of another source with other TXT records at one name.
pub struct Changed<'a> {
    pub source: &'a dyn Dns,
    pub name: &'a str,
    pub texts: Vec<Vec<u8>>,
}

impl Dns for Changed<'_> {
    fn ask(&self, name: &str, kind: Kind) -> Answer {
        if name.eq_ignore_ascii_case(self.name) {
            return match kind {
                Kind::Text => Answer::Found(self.texts.iter().cloned().map(Value::Text).collect()),
                _ => match self.source.ask(name, kind) {
                    Answer::NoName => Answer::NoData,
                    answer => answer,
                },
            };
        }
        self.source.ask(name, kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counting(Cell<usize>, Answer);

    impl Dns for Counting {
        fn ask(&self, _: &str, _: Kind) -> Answer {
            self.0.set(self.0.get() + 1);
            self.1.clone()
        }
    }

    #[test]
    fn asks_once() {
        let dns = Remembered::new(Counting(Cell::new(0), Answer::NoData));
        assert_eq!(dns.ask("A.example", Kind::Text), Answer::NoData);
        assert_eq!(dns.ask("a.example", Kind::Text), Answer::NoData);
        assert_eq!(dns.source.0.get(), 1);
        assert_eq!(dns.record(), "a.example TXT !nodata\n");
    }

    #[test]
    fn stops_asking_a_silent_server() {
        let dns = Remembered::new(Counting(Cell::new(0), Answer::Failed(Failure::Silence)));
        for number in 0..10 {
            let answer = dns.ask(&format!("{number}.example"), Kind::Text);
            assert_eq!(answer, Answer::Failed(Failure::Silence));
        }
        assert_eq!(dns.source.0.get(), MOST_SILENCES);
    }

    #[test]
    fn stops_at_the_limit() {
        let dns = Remembered::new(Counting(Cell::new(0), Answer::NoName));
        for number in 0..MOST_QUESTIONS {
            assert_eq!(dns.ask(&number.to_string(), Kind::Four), Answer::NoName);
        }
        assert_eq!(
            dns.ask("one.more", Kind::Four),
            Answer::Failed(Failure::Limit)
        );
        assert!(
            Failure::Limit
                .to_string()
                .contains("400 questions or 60 seconds")
        );
    }

    #[test]
    fn stops_after_a_while() {
        let mut dns = Remembered::new(Counting(Cell::new(0), Answer::NoName));
        assert_eq!(dns.longest, Duration::from_mins(1));
        assert_eq!(dns.ask("a.example", Kind::Four), Answer::NoName);
        dns.longest = Duration::ZERO;
        assert_eq!(dns.ask("a.example", Kind::Four), Answer::NoName);
        assert_eq!(
            dns.ask("b.example", Kind::Four),
            Answer::Failed(Failure::Limit)
        );
        assert_eq!(dns.source.0.get(), 1);
    }

    #[test]
    fn changes_one_name() {
        let source = Counting(Cell::new(0), Answer::NoName);
        let dns = Changed {
            source: &source,
            name: "a.example",
            texts: vec![b"new".to_vec()],
        };
        assert_eq!(dns.texts("A.example"), Ok(vec![b"new".to_vec()]));
        assert_eq!(dns.texts("b.example"), Ok(Vec::new()));
        assert_eq!(dns.ask("a.example", Kind::Four), Answer::NoData);
    }
}
