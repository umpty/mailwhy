use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::Draft;
use crate::dkim::key::{self, Unusable};
use crate::dkim::{Checked, Reason, published};
use crate::dns::Dns;
use crate::name;

const EDWARDS_LENGTH: usize = 32;

/// Records that may be what the owner of a key meant to publish. Which one is right shows when
/// the signature is checked with it.
pub(super) fn drafts(checked: &Checked, dns: &dyn Dns) -> Vec<Draft> {
    match &checked.reason {
        Some(Reason::NoKey(None)) => misplaced(checked, dns),
        Some(Reason::SeveralKeys(records)) => {
            let whole = records
                .iter()
                .map(|record| Draft::new(record).own_message());
            whole
                .chain(records.iter().flat_map(|record| repaired(record)))
                .collect()
        }
        Some(
            Reason::Unusable(
                Unusable::NoKey
                | Unusable::Tags(_)
                | Unusable::Version
                | Unusable::Type(_)
                | Unusable::Encoding
                | Unusable::Structure,
            )
            | Reason::Restricted(_)
            | Reason::OtherAlgorithm,
        ) => checked.record.as_deref().map_or_else(Vec::new, repaired),
        _ => Vec::new(),
    }
}

/// Looks at the names where a key ends up when a form asks for only a part of the name.
fn misplaced(checked: &Checked, dns: &dyn Dns) -> Vec<Draft> {
    let (selector, domain) = (&checked.selector, &checked.domain);
    let registered = name::registered(domain);
    let mut names = vec![
        format!("{selector}._domainkey.{domain}.{domain}"),
        format!("{selector}._domainkey.{domain}.{registered}"),
        format!("{selector}._domainkey.{registered}"),
        format!("{selector}.{domain}"),
        format!("{selector}.domainkey.{domain}"),
        format!("{selector}_domainkey.{domain}"),
        format!("_domainkey.{selector}.{domain}"),
    ];
    names.sort_unstable();
    names.dedup();
    let mut drafts = Vec::new();
    for name in names {
        if name == checked.key_name() || !name::is_name(&name) {
            continue;
        }
        for record in published(&name, dns).unwrap_or_default() {
            let whole = Draft::new(&record).own_message();
            let found = std::iter::once(whole).chain(repaired(&record));
            drafts.extend(found.map(|draft| Draft {
                elsewhere: Some(name.clone()),
                old: Some(record.clone()),
                ..draft
            }));
        }
    }
    drafts
}

/// Reads the key out of a damaged record and writes it down the way it should be.
fn repaired(record: &str) -> Vec<Draft> {
    let plain = without_marks(record);
    let start = plain
        .match_indices(['p', 'P'])
        .map(|(at, _)| at)
        .find(|&at| plain[at + 1..].starts_with(['=', ':']) && !tag_goes_on(&plain[..at]));
    let value = start.map_or(plain.as_str(), |at| &plain[at + 2..]);
    let encoded: String = value
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || "+/=".contains(*character))
        .collect();
    let Some(bytes) = key::decode(&encoded).filter(|bytes| bytes.len() >= EDWARDS_LENGTH) else {
        return Vec::new();
    };
    let short = STANDARD.encode(&bytes[bytes.len() - EDWARDS_LENGTH..]);
    // What the owner limited the key to stays, unless only a key without it proves the message.
    let limits: Vec<String> = parts(record)
        .into_iter()
        .filter(|part| is_right_limit(part))
        .collect();
    let whole = |limits: &[String], kind: &str, key: &str| {
        let kind = format!("k={kind}");
        let key = format!("p={key}");
        let tags = [&["v=DKIM1".to_owned(), kind], limits, &[key]].concat();
        Draft::new(tags.join("; ")).own_message()
    };
    let mut drafts = Vec::new();
    let mut kept: Vec<Vec<String>> = vec![limits.clone()];
    kept.extend((0..limits.len()).map(|at| [&limits[..at], &limits[at + 1..]].concat()));
    kept.push(Vec::new());
    for limits in kept {
        drafts.push(whole(&limits, "rsa", &encoded));
        drafts.push(whole(&limits, "ed25519", &short));
    }
    drafts
}

/// The tags of a key that limit its use, without spaces.
pub(super) fn parts(record: &str) -> Vec<String> {
    without_marks(record)
        .split([';', ','])
        .filter(|part| {
            let name = part.split('=').next().unwrap_or_default();
            part.contains('=') && matches!(name, "t" | "s" | "h" | "g" | "n")
        })
        .map(ToOwned::to_owned)
        .collect()
}

fn is_right_limit(part: &str) -> bool {
    part.split_once('=').is_some_and(|(name, list)| {
        let known: &[&str] = match name {
            "t" => &["y", "s"],
            "s" => &["*", "email", "tlsrpt"],
            "h" => &["sha1", "sha256"],
            _ => &[],
        };
        list.split(':').all(|value| known.contains(&value))
    })
}

fn without_marks(record: &str) -> String {
    record
        .replace("-----BEGIN PUBLIC KEY-----", "")
        .replace("-----END PUBLIC KEY-----", "")
        .replace("\\n", "")
        .chars()
        .filter(|character| !matches!(character, '"' | '\'' | '\\') && !character.is_whitespace())
        .collect()
}

fn tag_goes_on(before: &str) -> bool {
    before.ends_with(|last: char| last.is_ascii_alphanumeric() || "+/=".contains(last))
}
