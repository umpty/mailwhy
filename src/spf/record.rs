use std::net::{Ipv4Addr, Ipv6Addr};

use super::macros::Spec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qualifier {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mechanism {
    All,
    Include(Spec),
    Address(Option<Spec>, Sizes),
    Exchange(Option<Spec>, Sizes),
    Pointer(Option<Spec>),
    Four(Ipv4Addr, u8),
    Six(Ipv6Addr, u8),
    Exists(Spec),
}

/// How many leading bits of an address have to agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sizes {
    pub four: u8,
    pub six: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directive {
    pub text: String,
    pub qualifier: Qualifier,
    pub mechanism: Mechanism,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub directives: Vec<Directive>,
    pub redirect: Option<Spec>,
}

/// Whether a TXT record is meant for SPF at all.
pub fn is_spf(text: &[u8]) -> bool {
    const VERSION: &[u8] = b"v=spf1";
    text.get(..VERSION.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(VERSION))
        && matches!(text.get(VERSION.len()), None | Some(b' '))
}

impl Record {
    /// Reads a record, or returns the first term that is wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut record = Self::default();
        let mut explained = false;
        for term in text.split(' ').skip(1).filter(|term| !term.is_empty()) {
            let wrong = || term.to_owned();
            match modifier(term) {
                Some((name, value)) if name.eq_ignore_ascii_case("redirect") => {
                    let target = Spec::domain(value).ok_or_else(wrong)?;
                    if record.redirect.replace(target).is_some() {
                        return Err(wrong());
                    }
                }
                Some((name, value)) if name.eq_ignore_ascii_case("exp") => {
                    if Spec::domain(value).is_none() || std::mem::replace(&mut explained, true) {
                        return Err(wrong());
                    }
                }
                Some((_, value)) => _ = Spec::any(value).ok_or_else(wrong)?,
                None => record.directives.push(directive(term).ok_or_else(wrong)?),
            }
        }
        Ok(record)
    }
}

fn modifier(term: &str) -> Option<(&str, &str)> {
    let end = term.find(['=', ':', '/'])?;
    let (name, rest) = term.split_at(end);
    let value = rest.strip_prefix('=')?;
    let named = name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    named.then_some((name, value))
}

fn directive(term: &str) -> Option<Directive> {
    let (qualifier, rest) = match term.as_bytes().first()? {
        b'+' => (Qualifier::Pass, &term[1..]),
        b'-' => (Qualifier::Fail, &term[1..]),
        b'~' => (Qualifier::SoftFail, &term[1..]),
        b'?' => (Qualifier::Neutral, &term[1..]),
        _ => (Qualifier::Pass, term),
    };
    let end = rest.find([':', '/']).unwrap_or(rest.len());
    let (name, argument) = rest.split_at(end);
    let mechanism = match name.to_ascii_lowercase().as_str() {
        "all" if argument.is_empty() => Mechanism::All,
        "include" => Mechanism::Include(Spec::domain(argument.strip_prefix(':')?)?),
        "exists" => Mechanism::Exists(Spec::domain(argument.strip_prefix(':')?)?),
        "a" => {
            let (target, sizes) = target(argument)?;
            Mechanism::Address(target, sizes)
        }
        "mx" => {
            let (target, sizes) = target(argument)?;
            Mechanism::Exchange(target, sizes)
        }
        "ptr" if argument.is_empty() => Mechanism::Pointer(None),
        "ptr" => Mechanism::Pointer(Some(Spec::domain(argument.strip_prefix(':')?)?)),
        "ip4" => {
            let (address, size) = network(argument.strip_prefix(':')?, 32)?;
            Mechanism::Four(address.parse().ok()?, size)
        }
        "ip6" => {
            let (address, size) = network(argument.strip_prefix(':')?, 128)?;
            Mechanism::Six(address.parse().ok()?, size)
        }
        _ => return None,
    };
    Some(Directive {
        text: term.to_owned(),
        qualifier,
        mechanism,
    })
}

/// The domain and the sizes of `a` and `mx`: `:domain/24//64`, of which each part is optional.
fn target(argument: &str) -> Option<(Option<Spec>, Sizes)> {
    let (rest, six) = match argument.rfind("//") {
        Some(at) => (&argument[..at], bits(&argument[at + 2..], 128)?),
        None => (argument, 128),
    };
    // A slash can also be a part of the name or of a macro in it.
    let is_size = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let (rest, four) = match rest.rsplit_once('/') {
        Some((rest, size)) if is_size(size) => (rest, bits(size, 32)?),
        _ => (rest, 32),
    };
    let spec = if rest.is_empty() {
        None
    } else {
        Some(Spec::domain(rest.strip_prefix(':')?)?)
    };
    Some((spec, Sizes { four, six }))
}

fn network(argument: &str, most: u8) -> Option<(&str, u8)> {
    match argument.split_once('/') {
        Some((address, size)) => Some((address, bits(size, most)?)),
        None => Some((argument, most)),
    }
}

fn bits(text: &str, most: u8) -> Option<u8> {
    let plain = text.bytes().all(|byte| byte.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    let size = text.parse().ok()?;
    (plain && size <= most).then_some(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_its_records() {
        for text in ["v=spf1", "v=spf1 -all", "V=SPF1 a"] {
            assert!(is_spf(text.as_bytes()), "{text}");
        }
        for text in [
            "",
            "v=spf10 a",
            "v=spf2.0/pra",
            " v=spf1",
            "\"v=spf1 a\"",
            "v=spf1;",
        ] {
            assert!(!is_spf(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn reads_every_mechanism() {
        let text = "v=spf1  +a -mx:b.example/24//64 ~ptr ?ip4:192.0.2.0/24 ip6:2001:db8::/32 \
                    include:c.example exists:%{i/}.d.example a//0 a:x:y/z.example -all redirect=e.example x=%{s}";
        let record = Record::parse(text).unwrap();
        assert_eq!(record.directives.len(), 10);
        assert!(record.redirect.is_some());
        assert_eq!(record.directives[1].qualifier, Qualifier::Fail);
        assert_eq!(record.directives[1].text, "-mx:b.example/24//64");
        let Mechanism::Exchange(Some(_), sizes) = &record.directives[1].mechanism else {
            panic!("no mx");
        };
        assert_eq!(*sizes, Sizes { four: 24, six: 64 });
    }

    #[test]
    fn names_the_wrong_term() {
        for term in [
            "ip4:192.0.2",
            "ip4:192.0.2.1/33",
            "ip4:192.0.2.1/024",
            "ip4",
            "ip4:",
            "ipv4:192.0.2.1",
            "ip6:192.0.2.1",
            "ip6:2001:db8::/129",
            "include",
            "include:",
            "include:nodots",
            "include:a.example/24",
            "a:",
            "a:/24",
            "a/33",
            "a//129",
            "a/",
            "mx:a.example:25",
            "a:x/a.example/",
            "all:x",
            "all/8",
            "exists",
            "ptr:",
            "redirect=",
            "redirect:x.example",
            "exp=",
            "-",
            "x",
            "x=%",
            "x=%{q}",
            "x=%{\u{fc}}",
            "\u{2013}all",
            "a:%{c}.example",
            "include:%{d0}",
        ] {
            let text = format!("v=spf1 a {term} -all");
            assert_eq!(Record::parse(&text), Err(term.to_owned()), "{term}");
        }
        assert!(Record::parse("v=spf1 redirect=a.example redirect=b.example").is_err());
        assert!(Record::parse("v=spf1 exp=a.example exp=b.example").is_err());
    }
}
