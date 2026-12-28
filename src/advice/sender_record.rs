use std::net::IpAddr;

use super::{Condition, Draft};
use crate::dns::Dns;
use crate::name;
use crate::route::Border;
use crate::spf::macros::Spec;
use crate::spf::record::{Mechanism, Qualifier, Record};
use crate::spf::{self, Checked, Outcome, Problem};

/// The names under which large providers keep the list of their servers, by the name of a server.
/// A wrong or old line does no harm: an entry is used only when it allows the client.
const PROVIDERS: [(&str, &str); 11] = [
    ("google.com", "_spf.google.com"),
    ("outlook.com", "spf.protection.outlook.com"),
    ("amazonses.com", "amazonses.com"),
    ("sendgrid.net", "sendgrid.net"),
    ("mailgun.net", "mailgun.org"),
    ("mailgun.org", "mailgun.org"),
    ("mtasv.net", "spf.mtasv.net"),
    ("mandrillapp.com", "spf.mandrillapp.com"),
    ("mailjet.com", "spf.mailjet.com"),
    ("messagingengine.com", "spf.messagingengine.com"),
    ("ovh.net", "mx.ovh.com"),
];

/// Records for the domain that allow the client. There is always one record: a second one next
/// to it would make every check of the domain fail.
pub(super) fn drafts(
    checked: &Checked,
    client: IpAddr,
    border: &Border,
    dns: &dyn Dns,
) -> Vec<Draft> {
    let domain = checked.domain.as_str();
    let own = |problem: &str| problem == domain;
    let bases = match &checked.problem {
        None if checked.outcome == Outcome::None => match damaged(domain, dns) {
            Some(bases) => bases,
            None => return first_record(client, border, dns),
        },
        // A term such as `ip4=` is a modifier that means nothing, so nobody calls it a mistake.
        None => {
            let record = checked.record.clone();
            record
                .as_deref()
                .and_then(repaired)
                .into_iter()
                .chain(record)
                .collect()
        }
        Some(Problem::SeveralRecords { domain, records }) if own(domain) => {
            merged(records).into_iter().collect()
        }
        Some(Problem::Syntax { domain, .. }) if own(domain) => checked
            .record
            .as_deref()
            .and_then(repaired)
            .into_iter()
            .collect(),
        Some(Problem::NoRecord { domain, target }) if own(domain) => checked
            .record
            .as_deref()
            .and_then(|record| without(record, target))
            .into_iter()
            .collect(),
        Some(Problem::TooManyLookups) => checked
            .record
            .as_deref()
            .and_then(once)
            .into_iter()
            .collect(),
        Some(_) => Vec::new(),
    };
    let mut drafts = Vec::new();
    // A repair can let a stranger pass as well as a new term can, so each has the condition.
    let refusal = checked
        .term
        .as_deref()
        .filter(|term| term.starts_with(['-', '~']) && !term.ends_with("all"));
    let draft = |text: String, added: bool| Draft {
        condition: Some(Condition::KnownClient(client)),
        added,
        overrules: refusal
            .filter(|term| added && text.contains(term))
            .map(ToOwned::to_owned),
        ..Draft::new(text)
    };
    for base in bases {
        drafts.push(draft(base.clone(), false));
        for term in terms(client, border, dns) {
            drafts.extend(with(&base, &term).into_iter().map(|text| draft(text, true)));
        }
    }
    drafts.retain(|draft| {
        spf::cost(domain, &draft.text, dns).problem.is_none()
            && !spf::allows_everybody(domain, &draft.text, dns)
    });
    drafts
}

fn first_record(client: IpAddr, border: &Border, dns: &dyn Dns) -> Vec<Draft> {
    terms(client, border, dns)
        .into_iter()
        .map(|term| Draft {
            condition: Some(Condition::FirstRecord(client)),
            added: true,
            ..Draft::new(format!("v=spf1 {term} ~all"))
        })
        .collect()
}

/// Ways to allow the client: by the list of its provider, or by its address.
fn terms(client: IpAddr, border: &Border, dns: &dyn Dns) -> Vec<String> {
    let known = |host: &str| {
        PROVIDERS
            .iter()
            .find(|(provider, _)| name::is_within(host, provider))
            .map(|(_, list)| *list)
    };
    // Not every receiver writes down the name of the client, so DNS is asked for it too.
    let hosts = border
        .host
        .clone()
        .into_iter()
        .chain(spf::validated(client, dns));
    let list = hosts
        .into_iter()
        .find_map(|host| known(&host))
        .filter(|list| {
            let sender = spf::Sender {
                address: client,
                helo: None,
                local: None,
                domain: list,
            };
            spf::check(&sender, dns).outcome == Outcome::Pass
        });
    let address = match client {
        IpAddr::V4(address) => format!("ip4:{address}"),
        IpAddr::V6(address) => format!("ip6:{address}"),
    };
    list.map(|list| format!("include:{list}"))
        .into_iter()
        .chain([address])
        .collect()
}

fn words(record: &str) -> impl Iterator<Item = &str> {
    record.split(' ').filter(|word| !word.is_empty())
}

/// The record with a term before the one that ends it, or else in front.
fn with(record: &str, term: &str) -> Vec<String> {
    let words: Vec<&str> = words(record).collect();
    let end = words
        .iter()
        .position(|word| {
            let word = word
                .trim_start_matches(['+', '-', '~', '?'])
                .to_ascii_lowercase();
            word == "all" || word.starts_with("redirect=") || word.starts_with("exp=")
        })
        .unwrap_or(words.len());
    [end, 1]
        .into_iter()
        .map(|at| [&words[..at], &[term], &words[at..]].concat().join(" "))
        .collect()
}

/// One record that allows what each of several allowed. Nothing when that cannot be told apart
/// from what they refuse.
fn merged(records: &[String]) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    let mut mildest = Qualifier::Fail;
    for text in records {
        let record = Record::parse(text).ok()?;
        if records.iter().all(|other| other == text) {
            return Some(text.clone());
        }
        if record.redirect.is_some() {
            return None;
        }
        // A record that does not say how it ends has no opinion about the rest.
        let mut end = Qualifier::Neutral;
        for directive in record.directives {
            match (directive.mechanism, directive.qualifier) {
                (Mechanism::All, qualifier) => {
                    end = qualifier;
                    break;
                }
                (_, Qualifier::Pass) if !terms.contains(&directive.text) => {
                    terms.push(directive.text);
                }
                (_, Qualifier::Pass) => {}
                _ => return None,
            }
        }
        mildest = match (mildest, end) {
            (_, Qualifier::Pass) => return None,
            (Qualifier::Neutral, _) | (_, Qualifier::Neutral) => Qualifier::Neutral,
            (Qualifier::SoftFail, _) | (_, Qualifier::SoftFail) => Qualifier::SoftFail,
            _ => Qualifier::Fail,
        };
    }
    let end = match mildest {
        Qualifier::Fail => "-all",
        Qualifier::SoftFail => "~all",
        _ => "?all",
    };
    Some(format!("v=spf1 {} {end}", terms.join(" ")))
}

/// The record without the terms that name a domain without a record.
fn without(record: &str, target: &str) -> Option<String> {
    let names = |word: &str| {
        let word = word.trim_start_matches(['+', '-', '~', '?']);
        let argument = ["include:", "redirect="].into_iter().find_map(|start| {
            let found = word.get(..start.len())?.eq_ignore_ascii_case(start);
            found.then(|| &word[start.len()..])
        });
        argument.is_some_and(|name| {
            name.strip_suffix('.')
                .unwrap_or(name)
                .eq_ignore_ascii_case(target)
        })
    };
    let kept: Vec<&str> = words(record).filter(|word| !names(word)).collect();
    if kept.len() == words(record).count() {
        return None;
    }
    let kept = kept.join(" ");
    let parsed = Record::parse(&kept).ok()?;
    let ends = parsed.redirect.is_some()
        || parsed
            .directives
            .iter()
            .any(|directive| directive.mechanism == Mechanism::All);
    Some(if ends { kept } else { format!("{kept} ~all") })
}

/// The record with every term once.
fn once(record: &str) -> Option<String> {
    let mut kept: Vec<&str> = Vec::new();
    for word in words(record) {
        if !kept.contains(&word) {
            kept.push(word);
        }
    }
    let text = kept.join(" ");
    (kept.len() < words(record).count()).then_some(text)
}

/// Whether a text is an SPF record, or was meant to be one.
pub(super) fn is_meant(text: &[u8]) -> bool {
    const START: usize = 16;
    let start = String::from_utf8_lossy(&text[..text.len().min(START)]).to_ascii_lowercase();
    start.contains("spf1")
}

/// The terms of a record, written the way they should be.
pub(super) fn parts(record: &str) -> Vec<String> {
    let plain = without_marks(record);
    let start = plain
        .to_ascii_lowercase()
        .find("spf1")
        .map_or(0, |at| at + "spf1".len());
    joined(&plain[start..])
        .iter()
        .map(|term| repaired_term(term))
        .collect()
}

/// Texts at the domain that were meant to be its SPF record, written the way they should be.
fn damaged(domain: &str, dns: &dyn Dns) -> Option<Vec<String>> {
    let texts = dns.texts(domain).ok()?;
    let meant: Vec<String> = texts
        .iter()
        .filter(|text| is_meant(text))
        .map(|text| String::from_utf8_lossy(text).into_owned())
        .collect();
    (!meant.is_empty()).then(|| meant.iter().filter_map(|text| repaired(text)).collect())
}

/// Whether the record, with its mistakes corrected, lets everybody send. Whoever corrects only
/// the mistake opens the domain.
pub(super) fn opens_when_repaired(domain: &str, record: &str, dns: &dyn Dns) -> bool {
    repaired(record).is_some_and(|text| spf::allows_everybody(domain, &text, dns))
}

/// Corrects the mistakes that people make most. The result can be read, or there is none.
fn repaired(record: &str) -> Option<String> {
    let plain = without_marks(record);
    let start = plain.to_ascii_lowercase().find("spf1")? + "spf1".len();
    let mut kept = vec!["v=spf1".to_owned()];
    for word in joined(&plain[start..]) {
        let word = repaired_term(&word);
        if !kept.contains(&word) {
            kept.push(word);
        }
    }
    let text = kept.join(" ");
    Record::parse(&text).is_ok().then_some(text)
}

fn without_marks(record: &str) -> String {
    record
        .replace(['"', '\\', '\u{201c}', '\u{201d}'], "")
        .replace(['\u{2013}', '\u{2014}', '\u{2212}'], "-")
        .replace([',', ';', '\t', '\u{a0}'], " ")
}

/// The terms, with a space inside of one taken out: `ip4: 192.0.2.1` is one term, and
/// `mx: include:a.example` are two.
fn joined(text: &str) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    for word in words(text) {
        let address = word
            .split('/')
            .next()
            .unwrap_or(word)
            .parse::<IpAddr>()
            .is_ok();
        let name = word.contains('.') && !word.contains([':', '=']);
        match terms.last_mut() {
            Some(last) if last.ends_with([':', '=']) => {
                if address || name {
                    last.push_str(word);
                    continue;
                }
                last.pop();
            }
            Some(last) if word.starts_with(':') => {
                last.push_str(word);
                continue;
            }
            _ => {}
        }
        terms.push(word.to_owned());
    }
    terms
}

fn repaired_term(word: &str) -> String {
    let (sign, rest) = match word.chars().next() {
        Some(sign @ ('+' | '-' | '~' | '?')) => (sign.to_string(), &word[1..]),
        _ => (String::new(), word),
    };
    let word = rest.trim_end_matches('.');
    if let Some(sign) = word
        .strip_prefix("all")
        .filter(|sign| ["-", "~", "?"].contains(sign))
    {
        return format!("{sign}all");
    }
    let Some(at) = word.find([':', '=']) else {
        return match word.parse() {
            Ok(address) => format!("{sign}{}", network(address, "")),
            Err(_) => format!("{sign}{word}"),
        };
    };
    let (name, value) = (word[..at].to_ascii_lowercase(), &word[at + 1..]);
    let (address, size) = value
        .find('/')
        .map_or((value, ""), |slash| value.split_at(slash));
    let term = match name.as_str() {
        "ip" | "ip4" | "ip6" | "ipv4" | "ipv6" => match address.parse() {
            Ok(address) => network(address, size),
            Err(_) if Spec::domain(value).is_some() => format!("a:{value}"),
            Err(_) => format!("{name}:{value}"),
        },
        "includes" => format!("include:{value}"),
        "include" | "a" | "mx" | "exists" => format!("{name}:{value}"),
        "redirect" => format!("redirect={value}"),
        _ => word.to_owned(),
    };
    format!("{sign}{term}")
}

fn network(address: IpAddr, size: &str) -> String {
    match address {
        IpAddr::V4(address) => format!("ip4:{address}{size}"),
        IpAddr::V6(address) => format!("ip6:{address}{size}"),
    }
}

#[cfg(test)]
mod tests;
