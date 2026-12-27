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
        return vec![(name, Draft::new(harmless(&found.record.text)))];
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
            [one] => drafts.push((name, Draft::new(harmless(one)))),
            [] => {
                let meant = texts.iter().filter(|text| is_meant(text));
                drafts.extend(meant.map(|text| (name.clone(), Draft::new(harmless(text)))));
            }
        }
    }
    let name = record_name(&registered);
    let doubled = format!("{name}.{registered}");
    for text in texts(&doubled, dns).iter().filter(|text| is_meant(text)) {
        let elsewhere = Some(doubled.clone());
        drafts.push((
            name.clone(),
            Draft {
                elsewhere,
                ..Draft::new(harmless(text))
            },
        ));
    }
    drafts.push(first(author));
    drafts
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

fn is_meant(text: &str) -> bool {
    text.to_ascii_lowercase().contains("dmarc1")
}

/// The same record, written the way it should be and with `p=none`. Only the address for reports
/// is kept of the rest.
fn harmless(text: &str) -> String {
    let plain: String = text
        .chars()
        .filter(|character| !matches!(character, '"' | '\\'))
        .collect();
    let reports = plain
        .split(';')
        .filter_map(|part| part.split_once('='))
        .find(|(name, _)| name.trim_matches(is_space).eq_ignore_ascii_case("rua"))
        .map(|(_, value)| value.trim_matches(is_space))
        .filter(|value| value.starts_with("mailto:") && value.contains('@'));
    match reports {
        Some(reports) => format!("{VERSION}; p=none; rua={reports}"),
        None => format!("{VERSION}; p=none"),
    }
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
            Draft::new(parts.join(";"))
        })
        .collect()
}
