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
            let whole = records.iter().map(Draft::new);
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
            let found = std::iter::once(Draft::new(&record)).chain(repaired(&record));
            drafts.extend(found.map(|draft| Draft {
                elsewhere: Some(name.clone()),
                ..draft
            }));
        }
    }
    drafts
}

/// Reads the key out of a damaged record and writes it down the way it should be.
fn repaired(record: &str) -> Vec<Draft> {
    let plain: String = record
        .replace("-----BEGIN PUBLIC KEY-----", "")
        .replace("-----END PUBLIC KEY-----", "")
        .replace("\\n", "")
        .chars()
        .filter(|character| !matches!(character, '"' | '\'' | '\\') && !character.is_whitespace())
        .collect();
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
    vec![
        Draft::new(format!("v=DKIM1; k=rsa; p={encoded}")),
        Draft::new(format!("v=DKIM1; k=ed25519; p={short}")),
    ]
}

fn tag_goes_on(before: &str) -> bool {
    before.ends_with(|last: char| last.is_ascii_alphanumeric() || "+/=".contains(last))
}
