use std::fmt::Write;

use thiserror::Error;

use super::{Answer, Answers, Dns, Failure, Kind, Value};
use crate::name;

pub const LARGEST_FILE: usize = 16 << 20;
const MOST_ALIASES: usize = 9;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Unreadable {
    #[error("the file is larger than 16 MiB")]
    TooLarge,
    #[error("line {0}: expected a name, a type (TXT, A, AAAA, MX, PTR or CNAME) and a value")]
    Line(usize),
    #[error("line {0}: the value does not fit its type")]
    Value(usize),
    #[error("line {0}: this name and type have an answer already that says there is none")]
    Twice(usize),
}

/// Answers from a file, for a check without a network that gives the same result every time.
pub struct Recorded {
    answers: Answers,
    rest: Answer,
}

impl Recorded {
    pub fn parse(file: &[u8]) -> Result<Self, Unreadable> {
        if file.len() > LARGEST_FILE {
            return Err(Unreadable::TooLarge);
        }
        let mut answers = Answers::new();
        let mut rest = Answer::Failed(Failure::NotRecorded);
        for (index, line) in file.split(|&byte| byte == b'\n').enumerate() {
            let number = index + 1;
            let line = String::from_utf8_lossy(line);
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            let (owner, line) = word(line).ok_or(Unreadable::Line(number))?;
            if owner == "*" {
                rest = nothing(line).ok_or(Unreadable::Value(number))?;
                continue;
            }
            let (kind, value) = word(line).ok_or(Unreadable::Line(number))?;
            let kind = Kind::ALL
                .into_iter()
                .find(|known| known.name().eq_ignore_ascii_case(kind))
                .ok_or(Unreadable::Line(number))?;
            let owner = plain_name(owner).ok_or(Unreadable::Line(number))?;
            if !name::is_name(&owner) {
                return Err(Unreadable::Line(number));
            }
            let answer = match nothing(value) {
                Some(answer) => answer,
                None => Answer::Found(vec![read(kind, value).ok_or(Unreadable::Value(number))?]),
            };
            match (answers.get_mut(&(owner.clone(), kind)), answer) {
                (None, answer) => _ = answers.insert((owner, kind), answer),
                (Some(Answer::Found(values)), Answer::Found(more)) => values.extend(more),
                _ => return Err(Unreadable::Twice(number)),
            }
        }
        Ok(Self { answers, rest })
    }
}

impl Dns for Recorded {
    /// Follows aliases, as a name server does.
    fn ask(&self, name: &str, kind: Kind) -> Answer {
        let mut name = name.to_ascii_lowercase();
        for _ in 0..MOST_ALIASES {
            let question = (name.clone(), kind);
            if let Some(answer) = self.answers.get(&question) {
                return answer.clone();
            }
            match self.answers.get(&(question.0, Kind::Alias)) {
                Some(Answer::Found(values)) if kind != Kind::Alias => match values.first() {
                    Some(Value::Name(target)) => name.clone_from(target),
                    _ => return self.rest.clone(),
                },
                _ => return self.rest.clone(),
            }
        }
        Answer::Failed(Failure::Refused("alias loop".into()))
    }
}

fn word(line: &str) -> Option<(&str, &str)> {
    let (word, rest) = line.split_once([' ', '\t'])?;
    Some((word, rest.trim_start()))
}

fn nothing(value: &str) -> Option<Answer> {
    match value {
        "!nodata" => Some(Answer::NoData),
        "!nxdomain" => Some(Answer::NoName),
        "!timeout" => Some(Answer::Failed(Failure::Silence)),
        "!servfail" => Some(Answer::Failed(Failure::Refused("ServFail".into()))),
        _ => None,
    }
}

fn read(kind: Kind, value: &str) -> Option<Value> {
    match kind {
        Kind::Text => text(value).map(Value::Text),
        Kind::Four => value
            .parse()
            .ok()
            .map(|address| Value::Address(std::net::IpAddr::V4(address))),
        Kind::Six => value
            .parse()
            .ok()
            .map(|address| Value::Address(std::net::IpAddr::V6(address))),
        Kind::Exchange => {
            let (preference, target) = word(value)?;
            Some(Value::Exchange(preference.parse().ok()?, host(target)?))
        }
        Kind::Pointer | Kind::Alias => host(value).map(Value::Name),
    }
}

/// A target is kept without its final dot. The root, which is only a dot, is kept as it is.
fn host(text: &str) -> Option<String> {
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    (name.is_empty() || name::is_name(&name)).then_some(name)
}

/// A name in which `\\032` stands for the byte with that number, here a space.
fn plain_name(text: &str) -> Option<String> {
    let mut parts = text.strip_suffix('.').unwrap_or(text).split('\\');
    let mut name = parts.next()?.to_owned();
    for part in parts {
        let byte: u8 = part.get(..3)?.parse().ok()?;
        name.push(char::from(byte));
        name.push_str(&part[3..]);
    }
    Some(name.to_ascii_lowercase())
}

fn escaped_name(name: &str) -> String {
    let mut escaped = String::new();
    for character in name.chars() {
        match character {
            '!'..='~' if character != '\\' => escaped.push(character),
            _ => _ = write!(escaped, "\\{:03}", u32::from(character)),
        }
    }
    escaped
}

/// Either pieces between quotes, which are joined, or everything up to the end of the line.
fn text(value: &str) -> Option<Vec<u8>> {
    if !value.starts_with('"') {
        return Some(value.as_bytes().to_vec());
    }
    let mut bytes = value.bytes();
    let mut joined = Vec::new();
    let mut inside = false;
    while let Some(byte) = bytes.next() {
        match byte {
            b'"' => inside = !inside,
            b'\\' if inside => {
                let next = bytes.next()?;
                if next.is_ascii_digit() {
                    let digits = [next, bytes.next()?, bytes.next()?];
                    joined.push(std::str::from_utf8(&digits).ok()?.parse().ok()?);
                } else {
                    joined.push(next);
                }
            }
            _ if inside => joined.push(byte),
            b' ' | b'\t' => {}
            _ => return None,
        }
    }
    (!inside).then_some(joined)
}

/// One TXT value as a name server reads it from a file, in pieces of at most 255 bytes.
pub fn quote(text: &[u8]) -> String {
    let mut quoted = String::new();
    let pieces = text.chunks(255);
    for piece in if text.is_empty() {
        vec![text]
    } else {
        pieces.collect()
    } {
        if !quoted.is_empty() {
            quoted.push(' ');
        }
        quoted.push('"');
        for &byte in piece {
            match byte {
                b'"' | b'\\' => {
                    quoted.push('\\');
                    quoted.push(char::from(byte));
                }
                b' '..=b'~' => quoted.push(char::from(byte)),
                _ => _ = write!(quoted, "\\{byte:03}"),
            }
        }
        quoted.push('"');
    }
    quoted
}

pub(super) fn write(answers: &Answers) -> String {
    let mut file = String::new();
    for ((name, kind), answer) in answers {
        let name = escaped_name(name);
        let values = match answer {
            Answer::Found(values) => values.iter().map(show).collect(),
            Answer::NoData => vec!["!nodata".to_owned()],
            Answer::NoName => vec!["!nxdomain".to_owned()],
            Answer::Failed(Failure::Refused(_)) => vec!["!servfail".to_owned()],
            Answer::Failed(Failure::Silence) => vec!["!timeout".to_owned()],
            Answer::Failed(Failure::NotRecorded | Failure::Limit) => continue,
        };
        for value in values {
            _ = writeln!(file, "{name} {} {value}", kind.name());
        }
    }
    file
}

fn show(value: &Value) -> String {
    match value {
        Value::Text(text) => quote(text),
        Value::Address(address) => address.to_string(),
        Value::Name(name) => format!("{name}."),
        Value::Exchange(preference, name) => format!("{preference} {name}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrong(file: &str) -> Unreadable {
        Recorded::parse(file.as_bytes()).err().unwrap()
    }

    #[test]
    fn answers_what_is_written() {
        let file = br#"
# a comment
a.example. TXT "one " "t\"w\\o\009"
a.example TXT v=spf1 -all
a.example A 192.0.2.1
a.example AAAA 2001:db8::1
a.example mx 10 mail.a.example.
b.example TXT !nodata
c.example TXT !nxdomain
d.example TXT !timeout
e.example TXT !servfail
1.2.0.192.in-addr.arpa PTR A.example.
s.example CNAME .
o\032x.example A !nodata
"#;
        let dns = Recorded::parse(file).unwrap();
        let texts = vec![b"one t\"w\\o\t".to_vec(), b"v=spf1 -all".to_vec()];
        assert_eq!(dns.texts("A.EXAMPLE"), Ok(texts));
        let found = |value| Answer::Found(vec![value]);
        let address = |text: &str| found(Value::Address(text.parse().unwrap()));
        assert_eq!(dns.ask("a.example", Kind::Four), address("192.0.2.1"));
        assert_eq!(dns.ask("a.example", Kind::Six), address("2001:db8::1"));
        assert_eq!(
            dns.ask("a.example", Kind::Exchange),
            found(Value::Exchange(10, "mail.a.example".into()))
        );
        assert_eq!(dns.ask("b.example", Kind::Text), Answer::NoData);
        assert_eq!(dns.ask("c.example", Kind::Text), Answer::NoName);
        assert_eq!(dns.texts("d.example"), Err(Failure::Silence));
        assert_eq!(
            dns.texts("e.example"),
            Err(Failure::Refused("ServFail".into()))
        );
        assert_eq!(dns.texts("f.example"), Err(Failure::NotRecorded));
        assert_eq!(
            dns.ask("1.2.0.192.in-addr.arpa", Kind::Pointer),
            found(Value::Name("a.example".into()))
        );
        assert_eq!(
            dns.ask("s.example", Kind::Alias),
            found(Value::Name(String::new()))
        );
        assert_eq!(dns.ask("o x.example", Kind::Four), Answer::NoData);
        let written = write(&dns.answers);
        assert_eq!(
            write(&Recorded::parse(written.as_bytes()).unwrap().answers),
            written
        );
    }

    #[test]
    fn answers_the_rest_as_told() {
        let dns = Recorded::parse(b"* !nxdomain\n").unwrap();
        assert_eq!(dns.ask("a.example", Kind::Four), Answer::NoName);
    }

    #[test]
    fn follows_aliases() {
        let file =
            b"* !nodata\na.example CNAME b.example.\nb.example TXT x\nc.example CNAME c.example";
        let dns = Recorded::parse(file).unwrap();
        assert_eq!(dns.texts("a.example"), Ok(vec![b"x".to_vec()]));
        assert_eq!(dns.ask("a.example", Kind::Four), Answer::NoData);
        assert!(dns.texts("c.example").is_err());
    }

    #[test]
    fn names_the_line_that_is_wrong() {
        assert_eq!(wrong("\na.example"), Unreadable::Line(2));
        assert_eq!(wrong("a.example NS b."), Unreadable::Line(1));
        assert_eq!(wrong("a\\3.example A 192.0.2.1"), Unreadable::Line(1));
        assert_eq!(wrong("a..example A 192.0.2.1"), Unreadable::Line(1));
        assert_eq!(wrong("a.example A 192.0.2"), Unreadable::Value(1));
        assert_eq!(wrong("a.example TXT \"open"), Unreadable::Value(1));
        assert_eq!(wrong("a.example TXT \"one\" two"), Unreadable::Value(1));
        assert_eq!(wrong("* something"), Unreadable::Value(1));
        let twice = "a.example TXT !nodata\na.example TXT x";
        assert_eq!(wrong(twice), Unreadable::Twice(2));
        let large = vec![b'\n'; LARGEST_FILE + 1];
        assert_eq!(Recorded::parse(&large).err(), Some(Unreadable::TooLarge));
    }

    #[test]
    fn quotes_in_pieces() {
        assert_eq!(quote(b""), "\"\"");
        assert_eq!(quote(b"a\"b\\c\x1b"), r#""a\"b\\c\027""#);
        let long = quote(&[b'a'; 300]);
        assert_eq!(long.matches("\" \"").count(), 1);
        assert_eq!(text(&long).unwrap(), vec![b'a'; 300]);
    }
}
