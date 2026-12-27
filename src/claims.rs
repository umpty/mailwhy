use std::net::IpAddr;

use crate::message::Field;
use crate::name;

const LONGEST: usize = 16 << 10;
const METHODS: [&str; 4] = ["spf", "dkim", "dmarc", "arc"];

/// What a server wrote down about its own checks (RFC 8601).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Claims {
    /// The name the server gives itself. Some leave it out.
    pub server: Option<String>,
    /// The first result of each method, only of the methods known here.
    pub results: Vec<(&'static str, String)>,
    pub address: Option<IpAddr>,
}

impl Claims {
    /// Reads an `Authentication-Results` field.
    pub fn parse(field: &Field) -> Self {
        let text = field.text();
        let mut claims = Self {
            address: address(&text),
            ..Self::default()
        };
        let plain = without_comments(&text);
        for (index, part) in plain.split(';').enumerate() {
            let first = part.split_whitespace().next().unwrap_or_default();
            let Some((method, result)) = first.split_once('=') else {
                if index == 0 {
                    claims.server = name::domain(first);
                }
                continue;
            };
            let method = method.split('/').next().unwrap_or(method);
            let known = METHODS
                .iter()
                .find(|known| known.eq_ignore_ascii_case(method));
            if let Some(known) = known
                && !claims.results.iter().any(|(seen, _)| seen == known)
                && (1..=12).contains(&result.len())
                && result.bytes().all(|byte| byte.is_ascii_alphabetic())
            {
                claims.results.push((known, result.to_ascii_lowercase()));
            }
        }
        claims
    }
}

/// The address that a `Received-SPF` or `Authentication-Results` field says it was about.
pub fn address(text: &str) -> Option<IpAddr> {
    const BEFORE: [&str; 5] = [
        "client-ip=",
        "sender IP is ",
        "smtp.remote-ip=",
        "designates ",
        "policy.iprev=",
    ];
    BEFORE.iter().find_map(|before| {
        let start = text.find(before)? + before.len();
        let rest = text[start..].trim_start_matches(['"', '[']);
        let end = rest
            .find(|character: char| !(character.is_ascii_hexdigit() || ".:".contains(character)))
            .unwrap_or(rest.len());
        rest[..end]
            .parse()
            .ok()
            .map(|address: IpAddr| address.to_canonical())
    })
}

fn without_comments(text: &str) -> String {
    let mut plain = String::new();
    let mut depth = 0_usize;
    for character in text.chars().take(LONGEST) {
        match character {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth == 0 => plain.push(character),
            _ => {}
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Message;

    fn claims(value: &str) -> Claims {
        let file = format!("Authentication-Results: {value}\nFrom: a@b.example\n");
        Claims::parse(&Message::parse(file.as_bytes()).unwrap().fields[0])
    }

    #[test]
    fn reads_results() {
        let found = claims(
            "mx.google.com;\n dkim=pass header.i=@a.example (a; spf=fail);\n dkim=fail;\n \
             spf=softfail (google.com: domain of x@a.example does not designate 203.0.113.9 as permitted sender) \
             smtp.mailfrom=x@a.example;\n dmarc=fail (p=NONE) header.from=a.example; iprev=pass",
        );
        assert_eq!(found.server.as_deref(), Some("mx.google.com"));
        let results: Vec<String> = found
            .results
            .iter()
            .map(|(method, result)| format!("{method}={result}"))
            .collect();
        assert_eq!(results, ["dkim=pass", "spf=softfail", "dmarc=fail"]);
    }

    #[test]
    fn reads_a_field_without_a_server() {
        let found =
            claims("spf=pass (sender IP is 203.0.113.9)\n smtp.mailfrom=a.example; arc=none");
        assert_eq!(found.server, None);
        assert_eq!(found.address, Some("203.0.113.9".parse().unwrap()));
        assert_eq!(found.results.len(), 2);
    }

    #[test]
    fn finds_the_address() {
        for text in [
            "pass client-ip=203.0.113.9;",
            "pass client-ip=\"203.0.113.9\"",
            "designates 203.0.113.9 as permitted sender",
            "x smtp.remote-ip=203.0.113.9; y",
        ] {
            assert_eq!(
                address(text),
                Some("203.0.113.9".parse().unwrap()),
                "{text}"
            );
        }
        assert_eq!(address("client-ip=nothing"), None);
        assert_eq!(address("no address"), None);
    }

    #[test]
    fn leaves_out_what_is_no_result() {
        assert_eq!(
            claims("a.example; spf=\u{1b}[31m; dkim=averyveryverylongword").results,
            []
        );
    }
}
