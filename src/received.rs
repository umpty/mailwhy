use std::net::IpAddr;

use jiff::Timestamp;
use jiff::fmt::rfc2822::DateTimeParser;

use crate::name;

const LONGEST: usize = 16 << 10;

/// One `Received` field: a server writes down who handed it the message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hop {
    /// The name the other side gave itself. It can say anything, and is left out when the line does
    /// not show for certain where it ends.
    pub helo: Option<String>,
    /// The name that the server found for the address of the other side.
    pub host: Option<String>,
    pub address: Option<IpAddr>,
    /// The server that wrote the field.
    pub by: Option<String>,
    /// Somebody handed the message over. Without this the server passed it on to itself.
    pub handed: bool,
    /// It came by LMTP, POP3 or IMAP, or was fetched by a program of the receiver's own side. Such a
    /// step happens inside one receiver (RFC 2033).
    pub delivered: bool,
    /// The message began at this server: a local user or a local program wrote it.
    pub began: bool,
    /// The address that stands as the server, when `by` is an address and not a name.
    pub by_address: Option<IpAddr>,
    /// An address as the first word after `from`, without a comment that shows what the server found.
    pub from_address: Option<IpAddr>,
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
        let mut seen: Vec<String> = Vec::new();
        let mut value_follows = false;
        let mut from = Vec::new();
        let mut comments = Vec::new();
        let mut doubled = false;
        let mut whole = true;
        for (token, glued) in tokens {
            match token {
                // The word after a clause is its value, whatever it is: a client can call itself
                // `by` or `with`.
                Token::Word(word) if !value_follows && is_clause(word) => {
                    clause = word;
                    value_follows = true;
                    let name = word.to_ascii_lowercase();
                    doubled |=
                        matches!(name.as_str(), "from" | "by" | "with") && seen.contains(&name);
                    seen.push(name);
                }
                Token::Word(word) => {
                    if clause.eq_ignore_ascii_case("from") {
                        // `x([192.0.2.1])` can be all of one name, and so can two words.
                        whole &= !glued && from.is_empty();
                        from.push(word);
                    } else if clause.eq_ignore_ascii_case("by") && value_follows {
                        hop.by = name::domain(word);
                        hop.by_address = bracketed(word).or_else(|| number(word));
                    } else if clause.eq_ignore_ascii_case("with") && value_follows {
                        let protocol = word.to_ascii_uppercase();
                        hop.delivered = ["LMTP", "POP3", "IMAP"]
                            .iter()
                            .any(|start| protocol.starts_with(start));
                    }
                    value_follows = false;
                }
                Token::Comment(comment) if clause.eq_ignore_ascii_case("from") => {
                    comments.push(comment);
                }
                Token::Comment(comment) => {
                    hop.began |= begins_here(comment);
                    hop.delivered |= fetches(comment);
                }
            }
        }
        hop.handed = seen.iter().any(|name| name == "from");
        hop.from_address = from.first().and_then(|word| number(word));
        if doubled {
            // The client may have written a part of this line itself.
            return Self {
                handed: true,
                began: hop.began,
                date: hop.date,
                ..Self::default()
            };
        }
        hop.other_side(&from, &comments, whole);
        hop
    }

    fn other_side(&mut self, from: &[&str], comments: &[&str], whole: bool) {
        let first = from.first().copied().unwrap_or_default();
        let given = comments.iter().find_map(|comment| helo_in(comment));
        let mut found: Vec<(Option<String>, IpAddr)> = comments
            .iter()
            .filter_map(|comment| address_in(comment))
            .collect();
        found.dedup_by(|one, other| one.1 == other.1);
        match found.len() {
            0 => {}
            1 => {
                let (host, address) = found.remove(0);
                self.address = Some(address);
                self.host = host.and_then(|host| name::domain(&host));
            }
            // The client can put an address in its own name, so two leave open which is right.
            _ => return,
        }
        if given.is_some() {
            // Exim and qmail: the name before the comment is the one that the server found.
            self.host = self.host.take().or_else(|| found_name(first));
            self.address = self
                .address
                .or_else(|| bracketed(first))
                .or_else(|| number(first));
            self.helo = given;
        } else if whole {
            self.helo = name::domain(first);
        }
    }
}

/// Servers write down that a message began on the machine itself, for a local user or program.
fn begins_here(comment: &str) -> bool {
    let comment = comment.to_ascii_lowercase();
    comment.contains("from userid")
        || comment.contains("invoked by uid")
        || comment.contains("invoked for bounce")
        || comment
            .strip_prefix("from ")
            .is_some_and(|rest| rest.contains('@'))
}

/// Programs that fetch mail from another server and write it to a mailbox of their own.
fn fetches(comment: &str) -> bool {
    let comment = comment.trim_start().to_ascii_lowercase();
    comment.starts_with("fetchmail") || comment.starts_with("getmail")
}

fn found_name(word: &str) -> Option<String> {
    name::domain(word).filter(|name| name != "unknown")
}

fn is_clause(word: &str) -> bool {
    ["from", "by", "via", "with", "id", "for"]
        .iter()
        .any(|clause| word.eq_ignore_ascii_case(clause))
}

/// Splits into words, each with whether a comment follows without a space, and comments. Finds the
/// date after the last `;`.
fn tokens(value: &str) -> (Vec<(Token<'_>, bool)>, Option<&str>) {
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
                    found.push((Token::Comment(&value[start..at]), false));
                    comment = None;
                }
                _ => {}
            }
            continue;
        }
        let separates = character.is_whitespace() || matches!(character, '(' | ';');
        if separates && let Some(start) = word.take() {
            found.push((Token::Word(&value[start..at]), character == '('));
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
        found.push((Token::Word(&value[start..]), false));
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
/// What the client calls itself is not looked at.
fn address_in(comment: &str) -> Option<(Option<String>, IpAddr)> {
    let comment = comment.split("helo=").next().unwrap_or(comment);
    if ["HELO", "EHLO"]
        .iter()
        .any(|word| comment.trim_start().starts_with(word))
    {
        return None;
    }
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
    fn knows_the_steps_inside_a_receiver() {
        let hop =
            Hop::parse("by 2002:a05:7010:1::1 with SMTP id x; Mon, 1 Dec 2025 10:00:00 +0000");
        assert!(!hop.handed);
        assert!(!Hop::parse("(qmail 1 invoked by uid 89); 1 Dec 2025 10:00:00 -0000").handed);
        let hop = Hop::parse("from a.example by a.example with LMTP id x for <b@a.example>");
        assert!(hop.handed && hop.delivered && hop.address.is_none());
        assert!(!Hop::parse("from a (a [203.0.113.9]) by b.example with ESMTPS").delivered);
    }

    /// The client chooses its own name, and some servers write it down as it is.
    #[test]
    fn a_client_cannot_write_its_own_address() {
        for (name, address) in [
            ("by (unknown [203.0.113.66])", "203.0.113.66"),
            ("with (unknown [203.0.113.66])", "203.0.113.66"),
            ("[192.0.2.10] (unknown [203.0.113.66])", "203.0.113.66"),
            ("[203.0.113.66] (helo=[192.0.2.10])", "203.0.113.66"),
            ("unknown (HELO [192.0.2.10]) (203.0.113.66)", "203.0.113.66"),
            ("x([192.0.2.10]) (unknown [203.0.113.66])", ""),
            ("x (192.0.2.10) (unknown [203.0.113.66])", ""),
            ("x by b.example with LMTP (unknown [203.0.113.66])", ""),
            ("x from y (y [192.0.2.10]) (unknown [203.0.113.66])", ""),
        ] {
            let hop = Hop::parse(&format!("from {name} by mx.example with ESMTP id 1"));
            assert_eq!(
                hop.address.map(|one| one.to_string()),
                some(address),
                "{name}"
            );
            assert!(hop.handed && !hop.delivered, "{name}");
            let silent = Hop::parse(&format!("from {name} by mx.example"));
            assert!(silent.handed && !silent.delivered, "{name}");
        }
    }

    #[test]
    fn survives_long_values() {
        let long = format!("from a ({}", "\u{fc}(".repeat(LONGEST));
        assert_eq!(Hop::parse(&long).address, None);
    }
}
