use std::fmt::Write;
use std::net::IpAddr;

use crate::name;

const LONGEST: usize = 253;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Text(String),
    Letter {
        letter: u8,
        escaped: bool,
        keep: usize,
        turned: bool,
        delimiters: String,
    },
}

/// Text in a record that depends on the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec(Vec<Piece>);

/// What a macro is filled in with.
pub struct Values<'a> {
    pub address: IpAddr,
    /// What the client called itself, when that is known.
    pub helo: Option<&'a str>,
    /// The part of the sender before the `@`, when it may be shown to a name server.
    pub local: Option<&'a str>,
    pub sender_domain: &'a str,
    pub domain: &'a str,
}

/// Why the name cannot be made.
#[derive(Debug, PartialEq, Eq)]
pub enum Gap {
    /// It would show the part of the address before the `@`.
    Private,
    /// It is not known what the client called itself.
    Helo,
}

impl Spec {
    /// Any text with macros, as in a modifier that is not known.
    pub fn any(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let mut pieces = Vec::new();
        let mut plain = String::new();
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            at += 1;
            match byte {
                b'%' => {
                    match bytes.get(at)? {
                        b'%' => plain.push('%'),
                        b'_' => plain.push(' '),
                        b'-' => plain.push_str("%20"),
                        b'{' => {
                            let end = at + text[at..].find('}')?;
                            if !plain.is_empty() {
                                pieces.push(Piece::Text(std::mem::take(&mut plain)));
                            }
                            pieces.push(letter(&text[at + 1..end])?);
                            at = end;
                        }
                        _ => return None,
                    }
                    at += 1;
                }
                b'!'..=b'~' => plain.push(char::from(byte)),
                _ => return None,
            }
        }
        if !plain.is_empty() {
            pieces.push(Piece::Text(plain));
        }
        Some(Self(pieces))
    }

    /// A domain with macros, which ends in a top level domain or in a macro.
    pub fn domain(text: &str) -> Option<Self> {
        let spec = Self::any(text)?;
        let ends = match spec.0.last()? {
            Piece::Letter { .. } => true,
            Piece::Text(plain) => {
                let plain = plain.strip_suffix('.').unwrap_or(plain);
                let (_, last) = plain.rsplit_once('.')?;
                is_top_level(last) && !text.ends_with("%%") && !text.ends_with("%-")
            }
        };
        ends.then_some(spec)
    }

    /// Whether the result differs from one message to the next.
    pub fn varies(&self) -> bool {
        self.0
            .iter()
            .any(|piece| matches!(piece, Piece::Letter { letter, .. } if *letter != b'd'))
    }

    pub fn uses_validated_name(&self) -> bool {
        self.0
            .iter()
            .any(|piece| matches!(piece, Piece::Letter { letter: b'p', .. }))
    }

    /// Fills in the macros. `validated` is the name of the address that `%{p}` stands for.
    pub fn expand(&self, values: &Values<'_>, validated: &str) -> Result<String, Gap> {
        let mut name = String::new();
        for piece in &self.0 {
            match piece {
                Piece::Text(text) => name.push_str(text),
                Piece::Letter {
                    letter,
                    escaped,
                    keep,
                    turned,
                    delimiters,
                } => {
                    let value = match letter {
                        b's' => {
                            format!(
                                "{}@{}",
                                values.local.ok_or(Gap::Private)?,
                                values.sender_domain
                            )
                        }
                        b'l' => values.local.ok_or(Gap::Private)?.to_owned(),
                        b'o' => values.sender_domain.to_owned(),
                        b'd' => values.domain.to_owned(),
                        b'i' => dotted(values.address),
                        b'p' => validated.to_owned(),
                        b'v' if values.address.is_ipv4() => "in-addr".to_owned(),
                        b'v' => "ip6".to_owned(),
                        _ => values.helo.ok_or(Gap::Helo)?.to_owned(),
                    };
                    let value = transform(&value, *keep, *turned, delimiters);
                    name.push_str(&if *escaped { escape(&value) } else { value });
                }
            }
        }
        let name = name.strip_suffix('.').unwrap_or(&name);
        Ok(shorten(name).to_owned())
    }
}

fn letter(text: &str) -> Option<Piece> {
    let letter = *text.as_bytes().first()?;
    let rest = text.get(1..)?;
    if !b"slodiphv".contains(&letter.to_ascii_lowercase()) {
        return None;
    }
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (digits, rest) = rest.split_at(digits);
    let keep = if digits.is_empty() {
        usize::MAX
    } else {
        digits.parse().unwrap_or(usize::MAX)
    };
    let turned = rest.starts_with(['r', 'R']);
    let delimiters = &rest[usize::from(turned)..];
    let known = delimiters.bytes().all(|byte| b".-+,/_=".contains(&byte));
    (known && keep > 0).then(|| Piece::Letter {
        letter: letter.to_ascii_lowercase(),
        escaped: letter.is_ascii_uppercase(),
        keep,
        turned,
        delimiters: if delimiters.is_empty() {
            ".".into()
        } else {
            delimiters.into()
        },
    })
}

fn is_top_level(label: &str) -> bool {
    let plain = label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    plain
        && !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && !label.bytes().all(|byte| byte.is_ascii_digit())
}

fn dotted(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => name::nibbles(&address.octets())
            .collect::<Vec<_>>()
            .join("."),
    }
}

fn transform(value: &str, keep: usize, turned: bool, delimiters: &str) -> String {
    if keep == usize::MAX && !turned && delimiters == "." {
        return value.to_owned();
    }
    let mut parts: Vec<&str> = value
        .split(|character| delimiters.contains(character))
        .collect();
    if turned {
        parts.reverse();
    }
    parts[parts.len().saturating_sub(keep)..].join(".")
}

fn escape(value: &str) -> String {
    let mut escaped = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            escaped.push(char::from(byte));
        } else {
            _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped
}

fn shorten(name: &str) -> &str {
    let mut name = name;
    while name.len() > LONGEST {
        match name.split_once('.') {
            Some((_, rest)) => name = rest,
            None => break,
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expand(text: &str, address: &str) -> String {
        let values = Values {
            address: address.parse().unwrap(),
            helo: Some("mx.example.org"),
            local: Some("strong-bad"),
            sender_domain: "email.example.com",
            domain: "email.example.com",
        };
        Spec::any(text)
            .unwrap()
            .expand(&values, "mx.example.org")
            .unwrap()
    }

    #[test]
    fn expands_the_examples_of_the_standard() {
        for (text, expected) in [
            ("%{s}", "strong-bad@email.example.com"),
            ("%{o}", "email.example.com"),
            ("%{d4}", "email.example.com"),
            ("%{d2}", "example.com"),
            ("%{d1}", "com"),
            ("%{dr}", "com.example.email"),
            ("%{d2r}", "example.email"),
            ("%{l-}", "strong.bad"),
            ("%{lr}", "strong-bad"),
            ("%{lr-}", "bad.strong"),
            ("%{l1r-}", "strong"),
            (
                "%{ir}.%{v}._spf.%{d2}",
                "3.2.0.192.in-addr._spf.example.com",
            ),
            (
                "%{lr-}.lp.%{ir}.%{v}._spf.%{d2}",
                "bad.strong.lp.3.2.0.192.in-addr._spf.example.com",
            ),
            ("%{p}-%{h}", "mx.example.org-mx.example.org"),
            ("%{S}%%%_%-", "strong-bad%40email.example.com% %20"),
        ] {
            assert_eq!(expand(text, "192.0.2.3"), expected, "{text}");
        }
        assert_eq!(
            expand("%{ir}.%{v}._spf.%{d2}", "2001:db8::cb01"),
            "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com"
        );
    }

    #[test]
    fn shortens_from_the_left() {
        let long = format!("{}.example.com", vec!["abcdefgh"; 40].join("."));
        let name = expand(&long, "192.0.2.3");
        assert!(name.len() <= LONGEST && name.ends_with("abcdefgh.example.com"));
    }

    #[test]
    fn keeps_the_address_private() {
        let values = Values {
            address: "192.0.2.3".parse().unwrap(),
            helo: None,
            local: None,
            sender_domain: "a.example",
            domain: "a.example",
        };
        for text in ["%{l}.a.example", "%{s}"] {
            assert_eq!(
                Spec::any(text).unwrap().expand(&values, ""),
                Err(Gap::Private)
            );
        }
        let named = Spec::any("%{h}.a.example").unwrap();
        assert_eq!(named.expand(&values, ""), Err(Gap::Helo));
        assert!(Spec::any("%{o}").unwrap().expand(&values, "").is_ok());
    }

    #[test]
    fn a_domain_needs_an_end() {
        for text in ["a.example", "a.example.", "%{d}", "x%{i}", "a.xn--p1ai"] {
            assert!(Spec::domain(text).is_some(), "{text}");
        }
        for text in [
            "",
            "example",
            "a.1",
            "a.-b",
            "a.b-",
            "a.ex_ample",
            "a..",
            "a.%%",
            "%{d",
            "a.b/8",
        ] {
            assert!(Spec::domain(text).is_none(), "{text}");
        }
    }
}
