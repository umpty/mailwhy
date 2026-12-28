use super::Draft;
use crate::dmarc::{Checked, Record, record_name};
use crate::dns::Dns;
use crate::name;
use crate::tags::is_space;

const VERSION: &str = "v=DMARC1";

/// Records for a domain to which no policy applies. None of them asks for more than `p=none`,
/// because a stricter one can stop mail that nobody has looked at yet.
pub(super) fn drafts(author: &str, checked: &Checked, dns: &dyn Dns) -> Vec<(String, Draft)> {
    if let Some(found) = &checked.found {
        let name = record_name(&found.domain);
        return named(&name, harmless(&found.record.text));
    }
    let registered = name::registered(author);
    let mut drafts = Vec::new();
    for domain in [author, registered.as_str()] {
        let name = record_name(domain);
        let texts = texts(&name, dns);
        let mut records: Vec<&String> = texts
            .iter()
            .filter(|text| Record::parse(text.as_bytes()).is_some())
            .collect();
        records.dedup();
        match records[..] {
            // Which of several the owner wants is not for a program to say.
            [_, _, ..] => return Vec::new(),
            [one] => drafts.extend(named(&name, harmless(one))),
            [] => {
                let meant = texts.iter().filter(|text| is_meant(text));
                drafts.extend(meant.flat_map(|text| named(&name, harmless(text))));
            }
        }
    }
    let name = record_name(&registered);
    let doubled = format!("{name}.{registered}");
    for text in texts(&doubled, dns).iter().filter(|text| is_meant(text)) {
        drafts.extend(harmless(text).into_iter().map(|draft| {
            let elsewhere = Some(doubled.clone());
            let old = Some(text.clone());
            (
                name.clone(),
                Draft {
                    elsewhere,
                    old,
                    ..draft
                },
            )
        }));
    }
    drafts.push(first(author));
    drafts
}

fn named(name: &str, drafts: Vec<Draft>) -> Vec<(String, Draft)> {
    drafts
        .into_iter()
        .map(|draft| (name.to_owned(), draft))
        .collect()
}

/// The first record of an organization, which asks for nothing.
pub(super) fn first(author: &str) -> (String, Draft) {
    (
        record_name(&name::registered(author)),
        Draft::new(format!("{VERSION}; p=none")),
    )
}

fn texts(name: &str, dns: &dyn Dns) -> Vec<String> {
    let texts = dns.texts(name).unwrap_or_default();
    texts
        .iter()
        .map(|text| String::from_utf8_lossy(text).into_owned())
        .collect()
}

pub(super) fn is_meant(text: &str) -> bool {
    text.to_ascii_lowercase().contains("dmarc1")
}

/// The same record, written the way it should be and with `p=none`. What it says about reports and
/// about how the domains compare is kept, and as a last try the second is not.
fn harmless(text: &str) -> Vec<Draft> {
    let write = |kept: &[&str]| {
        let parts: Vec<String> = parts(text)
            .into_iter()
            .filter(|part| is_right(part, kept))
            .collect();
        Draft::new(
            [&[format!("{VERSION}; p=none")], &parts[..]]
                .concat()
                .join("; "),
        )
    };
    vec![
        write(&["rua", "ruf", "fo", "adkim", "aspf", "psd"]),
        write(&["rua", "ruf", "fo", "psd"]),
    ]
}

fn is_right(part: &str, kept: &[&str]) -> bool {
    let Some((name, value)) = part.split_once('=') else {
        return false;
    };
    kept.contains(&name)
        && match name {
            "adkim" | "aspf" => matches!(value, "r" | "s"),
            "psd" => matches!(value, "y" | "n" | "u"),
            "fo" => value
                .split(':')
                .all(|one| matches!(one, "0" | "1" | "d" | "s")),
            _ => value.starts_with("mailto:") && value.contains('@'),
        }
}

/// The tags of a record, except for its version. A comma ends one only when another tag follows.
pub(super) fn parts(record: &str) -> Vec<String> {
    const NAMES: [&str; 13] = [
        "p", "sp", "np", "adkim", "aspf", "rua", "ruf", "fo", "t", "psd", "pct", "rf", "ri",
    ];
    let plain: String = record
        .chars()
        .filter(|character| !matches!(character, '"' | '\\') && !is_space(*character))
        .collect();
    let mut parts: Vec<String> = Vec::new();
    for piece in plain.split_inclusive([';', ',']) {
        let text = piece.trim_end_matches([';', ',']);
        let name = text
            .split('=')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if text.contains('=') && NAMES.contains(&name.as_str()) {
            parts.push(format!("{name}{}", &text[name.len()..]));
        } else if let Some(last) = parts.last_mut()
            && last.starts_with("ru")
            && text.starts_with("mailto:")
        {
            last.push(',');
            last.push_str(text);
        }
    }
    parts
}

/// The record without the demand for exactly the same domain, for each check and for both.
pub(super) fn relaxed(text: &str) -> Vec<Draft> {
    [&["adkim"][..], &["aspf"], &["adkim", "aspf"]]
        .into_iter()
        .map(|tags| {
            let parts: Vec<String> = text
                .split(';')
                .map(|part| match part.split_once('=') {
                    Some((name, _))
                        if tags.contains(
                            &name.trim_matches(is_space).to_ascii_lowercase().as_str(),
                        ) =>
                    {
                        format!("{name}=r")
                    }
                    _ => part.to_owned(),
                })
                .collect();
            Draft::new(parts.join(";")).own_message()
        })
        .collect()
}
