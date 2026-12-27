use std::net::IpAddr;

use jiff::Timestamp;
use jiff::fmt::rfc2822::DateTimeParser;

use crate::name;

const LONGEST: usize = 16 << 10;

/// One `Received` field: a server writes down who handed it the message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hop {
    /// The name the other side gave itself. It can say anything.
    pub helo: Option<String>,
    /// The name that the server found for the address of the other side.
    pub host: Option<String>,
    pub address: Option<IpAddr>,
    /// The server that wrote the field.
    pub by: Option<String>,
    /// The other side signed in, so it was a program that sends mail and not a server.
    pub signed_in: bool,
    pub date: Option<Timestamp>,
}

#[derive(Debug, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    Comment(&'a str),
}

impl Hop {
    pub fn parse(value: &str) -> Self {
        let mut end = value.len().min(LONGEST);
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        let (tokens, date) = tokens(&value[..end]);
        let mut hop = Self {
            date: date.and_then(parse_date),
            ..Self::default()
        };
        let mut clause = "";
        let mut from = Vec::new();
        let mut comments = Vec::new();
        for token in tokens {
            match token {
                Token::Word(word) if is_clause(word) => clause = word,
                Token::Word(word) if clause.eq_ignore_ascii_case("from") => from.push(word),
                Token::Word(word) if clause.eq_ignore_ascii_case("by") => {
                    hop.by = hop.by.or_else(|| name::domain(word));
                }
                Token::Word(word) if clause.eq_ignore_ascii_case("with") => {
                    hop.signed_in |= signs_in(word);
                }
                Token::Comment(comment) if clause.eq_ignore_ascii_case("from") => {
                    comments.push(comment);
                }
                Token::Word(_) | Token::Comment(_) => {}
            }
        }
        hop.other_side(&from, &comments);
        hop
    }

    fn other_side(&mut self, from: &[&str], comments: &[&str]) {
        let first = from.first().copied().unwrap_or_default();
        let given = comments.iter().find_map(|comment| helo_in(comment));
        for comment in comments {
            if let Some((host, address)) = address_in(comment) {
                self.address = Some(address);
                self.host = host.and_then(|host| name::domain(&host));
                break;
            }
        }
        if given.is_some() {
            // Exim and qmail: the name before the comment is the one that the server found.
            self.host = self.host.take().or_else(|| found_name(first));
            self.address = self
                .address
                .or_else(|| bracketed(first))
                .or_else(|| number(first));
            self.helo = given;
        } else if !first.is_empty() {
            self.helo = name::domain(first);
        }
    }
}

fn found_name(word: &str) -> Option<String> {
    name::domain(word).filter(|name| name != "unknown")
}

fn is_clause(word: &str) -> bool {
    ["from", "by", "via", "with", "id", "for"]
        .iter()
        .any(|clause| word.eq_ignore_ascii_case(clause))
}

/// `ESMTPA`, `ESMTPSA` and the like (RFC 3848).
fn signs_in(word: &str) -> bool {
    let word = word.to_ascii_uppercase();
    [
        "ESMTPA",
        "ESMTPSA",
        "LMTPA",
        "LMTPSA",
        "UTF8SMTPA",
        "UTF8SMTPSA",
        "ASMTP",
    ]
    .contains(&word.as_str())
}

/// Splits into words and comments, and finds the date after the last `;`.
fn tokens(value: &str) -> (Vec<Token<'_>>, Option<&str>) {
    let mut found = Vec::new();
    let mut date = None;
    let mut word = None;
    let mut comment = None;
    let mut depth = 0_usize;
    let mut escaped = false;
    for (at, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(start) = comment {
            match character {
                '\\' => escaped = true,
                '(' => depth += 1,
                ')' if depth > 0 => depth -= 1,
                ')' => {
                    found.push(Token::Comment(&value[start..at]));
                    comment = None;
                }
                _ => {}
            }
            continue;
        }
        let separates = character.is_whitespace() || matches!(character, '(' | ';');
        if separates && let Some(start) = word.take() {
            found.push(Token::Word(&value[start..at]));
        }
        match character {
            '(' => comment = Some(at + 1),
            ';' => {
                date = Some(at + 1);
            }
            _ if !separates && word.is_none() => word = Some(at),
            _ => {}
        }
    }
    if let Some(start) = word {
        found.push(Token::Word(&value[start..]));
    }
    (found, date.map(|start| &value[start..]))
}

fn parse_date(text: &str) -> Option<Timestamp> {
    let plain = text
        .split('(')
        .next()?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    DateTimeParser::new()
        .relaxed_weekday(true)
        .parse_timestamp(&plain)
        .ok()
}

fn helo_in(comment: &str) -> Option<String> {
    let mut words = comment.split_whitespace();
    while let Some(word) = words.next() {
        if let Some(helo) = word.strip_prefix("helo=") {
            return Some(name::domain(helo).unwrap_or_default());
        }
        if word == "HELO" || word == "EHLO" {
            return Some(words.next().and_then(name::domain).unwrap_or_default());
        }
    }
    None
}

/// `host [address]`, `[address]:port`, `address` or `user@address`.
fn address_in(comment: &str) -> Option<(Option<String>, IpAddr)> {
    if let Some(open) = comment.find('[') {
        let close = open + comment[open..].find(']')?;
        let address = number(&comment[open + 1..close])?;
        let host = comment[..open].split_whitespace().next_back();
        let host = host
            .map(|host| host.rsplit('@').next().unwrap_or(host))
            .filter(|host| !host.eq_ignore_ascii_case("unknown"))
            .map(ToOwned::to_owned);
        return Some((host, address));
    }
    let word = comment.split_whitespace().next()?;
    number(word.rsplit('@').next().unwrap_or(word)).map(|address| (None, address))
}

fn bracketed(word: &str) -> Option<IpAddr> {
    let (address, _) = word.strip_prefix('[')?.split_once(']')?;
    number(address)
}

fn number(text: &str) -> Option<IpAddr> {
    let text = match text.get(..5) {
        Some(start) if start.eq_ignore_ascii_case("ipv6:") => &text[5..],
        _ => text,
    };
    let text = text.split('%').next().unwrap_or(text);
    text.parse()
        .ok()
        .map(|address: IpAddr| address.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(
        value: &str,
    ) -> (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) {
        let hop = Hop::parse(value);
        (
            hop.helo,
            hop.host,
            hop.address.map(|address| address.to_string()),
            hop.by,
        )
    }

    fn some(text: &str) -> Option<String> {
        (!text.is_empty()).then(|| text.to_owned())
    }

    #[test]
    fn reads_the_forms_of_known_servers() {
        for (value, helo, host, address, by) in [
            (
                "from helo.example (host.example [203.0.113.9])\r\n\t(using TLSv1.3 with cipher X)\r\n\tby mx.example (Postfix) with ESMTPS id 1\r\n\tfor <x@y.example>; Mon, 1 Dec 2025 10:00:00 +0100 (CET)",
                "helo.example",
                "host.example",
                "203.0.113.9",
                "mx.example",
            ),
            (
                "from helo.example (unknown [IPv6:2001:db8::1]) by mx.example with ESMTP",
                "helo.example",
                "",
                "2001:db8::1",
                "mx.example",
            ),
            (
                "from helo.example (host.example. [203.0.113.9]) by mx.google.com with ESMTPS id x",
                "helo.example",
                "host.example",
                "203.0.113.9",
                "mx.google.com",
            ),
            (
                "from host.example ([203.0.113.9]:4711 helo=helo.example) by mx.example with esmtps",
                "helo.example",
                "host.example",
                "203.0.113.9",
                "mx.example",
            ),
            (
                "from [203.0.113.9] (helo=helo.example) by mx.example with esmtp",
                "helo.example",
                "",
                "203.0.113.9",
                "mx.example",
            ),
            (
                "from A1.example (2001:db8::1) by B1.example (10.0.0.1) with Microsoft SMTP Server",
                "a1.example",
                "",
                "2001:db8::1",
                "b1.example",
            ),
            (
                "from unknown (HELO helo.example) (203.0.113.9) by mx.example with SMTP",
                "helo.example",
                "",
                "203.0.113.9",
                "mx.example",
            ),
            (
                "from host.example (HELO helo.example) (user@203.0.113.9) by mx.example with SMTP",
                "helo.example",
                "host.example",
                "203.0.113.9",
                "mx.example",
            ),
            (
                "from helo.example (user@host.example [203.0.113.9] (may be forged)) by mx.example",
                "helo.example",
                "host.example",
                "203.0.113.9",
                "mx.example",
            ),
            (
                "from 203.0.113.9 (EHLO helo.example) by 10.197.33.12 with SMTPs; Mon, 1 Dec 2025 10:00:00 +0000",
                "helo.example",
                "",
                "203.0.113.9",
                "",
            ),
            ("by 2002:a05:6000:1 with SMTP id x", "", "", "", ""),
            (
                "from [192.168.1.2] by mx.example with ESMTP",
                "",
                "",
                "",
                "mx.example",
            ),
            ("", "", "", "", ""),
            ("(((((", "", "", "", ""),
        ] {
            let expected = (some(helo), some(host), some(address), some(by));
            assert_eq!(hop(value), expected, "{value}");
        }
    }

    #[test]
    fn reads_the_date() {
        for date in [
            "Mon, 1 Dec 2025 10:00:00 +0100",
            "1 Dec 2025 10:00:00 +0100 (CET)",
            "Mon, 01 Dec 2025\r\n 09:00:00 GMT",
            "Tue, 1 Dec 2025 09:00:00 +0000",
        ] {
            let hop = Hop::parse(&format!("by mx.example (a; b); {date}"));
            assert_eq!(
                hop.date.unwrap().to_string(),
                "2025-12-01T09:00:00Z",
                "{date}"
            );
        }
        assert_eq!(Hop::parse("by mx.example; yesterday").date, None);
    }

    #[test]
    fn notices_who_signed_in() {
        assert!(
            Hop::parse("from [10.0.0.1] (x [203.0.113.9]) by a.example with ESMTPSA").signed_in
        );
        assert!(!Hop::parse("from x (x [203.0.113.9]) by a.example with ESMTPS").signed_in);
    }

    #[test]
    fn survives_long_values() {
        let long = format!("from a ({}", "\u{fc}(".repeat(LONGEST));
        assert_eq!(Hop::parse(&long).address, None);
    }
}
