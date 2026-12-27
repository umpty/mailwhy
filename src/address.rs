use crate::name;

const DEEPEST_COMMENT: usize = 20;
const MOST_ADDRESSES: usize = 100;

/// An address of which only the domain is ever shown.
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    pub(crate) local: String,
    pub domain: String,
}

/// Reads the addresses in the value of a `From` field. Returns nothing when any part of it
/// cannot be read with certainty, because then programs differ in what they show.
pub fn list(value: &str) -> Option<Vec<Address>> {
    let mut found = Vec::new();
    let mut element = Element::default();
    let mut comment = 0;
    let mut quoted = false;
    let mut angle = false;
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if quoted {
            match character {
                '\\' => element.push(characters.next()?, angle),
                '"' => {
                    quoted = false;
                    element.quoted(angle);
                }
                _ => element.push(character, angle),
            }
            continue;
        }
        if comment > 0 {
            match character {
                '\\' => _ = characters.next()?,
                '(' => comment += 1,
                ')' => comment -= 1,
                _ => {}
            }
            if comment > DEEPEST_COMMENT {
                return None;
            }
            continue;
        }
        match character {
            '"' => quoted = true,
            '(' => comment = 1,
            '<' if !angle && element.inside.is_none() => {
                angle = true;
                element.after_quote = 0;
                element.inside = Some(String::new());
            }
            '>' if angle => angle = false,
            '<' | '>' | ')' => return None,
            ':' if !angle => {
                if element.outside.contains('@') {
                    return None;
                }
                element = Element::default();
            }
            ',' | ';' if !angle => element.finish(&mut found)?,
            _ => element.push(character, angle),
        }
    }
    if quoted || angle || comment > 0 {
        return None;
    }
    element.finish(&mut found)?;
    (!found.is_empty()).then_some(found)
}

/// Reads one address such as that of a `Return-Path` field, with or without angle brackets.
pub fn one(value: &str) -> Option<Address> {
    let mut found = list(value)?;
    (found.len() == 1).then(|| found.remove(0))
}

#[derive(Default)]
struct Element {
    outside: String,
    inside: Option<String>,
    /// Where the last quoted part inside the address ends, before which `@` is plain text.
    after_quote: usize,
}

impl Element {
    fn target(&mut self, angle: bool) -> &mut String {
        match &mut self.inside {
            Some(inside) if angle => inside,
            _ => &mut self.outside,
        }
    }

    fn push(&mut self, character: char, angle: bool) {
        self.target(angle).push(character);
    }

    fn quoted(&mut self, angle: bool) {
        self.after_quote = self.target(angle).len();
    }

    fn finish(&mut self, found: &mut Vec<Address>) -> Option<()> {
        let element = std::mem::take(self);
        let bracketed = element.inside.is_some();
        let text = element.inside.unwrap_or(element.outside);
        if text.trim().is_empty() {
            return (!bracketed).then_some(());
        }
        let after_quote = if text.len() >= element.after_quote {
            element.after_quote
        } else {
            0
        };
        let at = after_quote + text.get(after_quote..)?.rfind('@')?;
        let mut local = text[..at].trim();
        if after_quote == 0
            && local.starts_with('@')
            && let Some((_, rest)) = local.split_once(':')
        {
            local = rest.trim();
        }
        let ambiguous = after_quote == 0
            && local.contains(|character: char| character == '@' || character.is_whitespace());
        if local.is_empty() || ambiguous || found.len() == MOST_ADDRESSES {
            return None;
        }
        found.push(Address {
            local: local.to_owned(),
            domain: name::domain(&text[at + 1..])?,
        });
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domains(value: &str) -> Option<Vec<String>> {
        Some(
            list(value)?
                .into_iter()
                .map(|address| address.domain)
                .collect(),
        )
    }

    #[test]
    fn finds_the_domain_that_counts() {
        for (value, domain) in [
            (" a@one.example\r\n", "one.example"),
            ("Shop <a@one.example>", "one.example"),
            ("\"b@two.example\" <a@one.example>", "one.example"),
            ("b@two.example <a@one.example>", "one.example"),
            ("\"x\\\" <b@two.example>\" <a@one.example>", "one.example"),
            ("a@one.example (b@two.example)", "one.example"),
            ("(one (two) three) a@One.Example.", "one.example"),
            ("\"a@b\"@one.example", "one.example"),
            ("<\"a@b c\"@one.example>", "one.example"),
            (
                "<@relay.example,@other.example:a@one.example>",
                "one.example",
            ),
            ("=?utf-8?q?b=40two.example?= <a@one.example>", "one.example"),
            ("Team: a@one.example;", "one.example"),
            ("a@b\u{fc}cher.example", "xn--bcher-kva.example"),
        ] {
            assert_eq!(domains(value), Some(vec![domain.to_owned()]), "{value}");
        }
    }

    #[test]
    fn finds_every_address() {
        let two = Some(vec!["one.example".to_owned(), "two.example".to_owned()]);
        assert_eq!(domains("a@one.example, B <b@two.example>"), two);
        assert_eq!(domains("Team: a@one.example, b@two.example;"), two);
    }

    #[test]
    fn refuses_what_can_be_read_in_two_ways() {
        for value in [
            "",
            "nobody",
            "<>",
            "<a@one.example",
            "a@one.example>",
            "<a@one.example><b@two.example>",
            "<a@one.example> <b@two.example>",
            "a@one.example b@two.example",
            "a@one.example@two.example",
            "<@one.example>",
            "\"a@one.example",
            "(a@one.example",
            "a@[192.0.2.1]",
            "a@one.example:b@two.example",
        ] {
            assert_eq!(domains(value), None, "{value}");
        }
        assert_eq!(domains(&"(".repeat(100_000)), None);
        assert_eq!(domains(&"a@b.example,".repeat(MOST_ADDRESSES + 1)), None);
    }

    #[test]
    fn reads_one_address() {
        assert_eq!(one("<a@one.example>").unwrap().domain, "one.example");
        assert!(one("a@one.example, b@two.example").is_none());
    }
}
