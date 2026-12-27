use std::net::IpAddr;

use crate::dkim::change::{self, FieldChange};
use crate::dkim::key::Key;
use crate::dkim::{self, Reason};
use crate::dmarc::{self, By};
use crate::dns::{Changed, Dns};
use crate::judge::{Author, Case, Judged, Verdict, judge, spf_from, would_count};
use crate::{name, spf};

mod key_record;
mod policy_record;
mod sender_record;

const MOST_EARLIER: usize = 5;

/// Why the message was not trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Nothing is wrong with the checks that are made here.
    NotHere,
    NoAuthor,
    SeveralAuthors,
    /// A signature of the author does not hold. Holds its place in the list.
    Signature {
        index: usize,
        change: Option<Change>,
    },
    /// SPF of the author does not allow the client.
    Sender,
    /// Another server passed the message on. An earlier client was allowed.
    Forwarded(IpAddr),
    /// The proof is there, and the DMARC record asks for exactly the same domain.
    Exact(Vec<String>),
    /// These domains of the same owner are proven, and no DMARC record ties them to the author.
    Untied(Vec<String>),
    /// Only these other domains are proven.
    OnlyOthers(Vec<String>),
    /// There is no proof of any domain.
    NoProof,
    /// Something could not be found out, and it decides.
    Unknown,
}

/// What happened to a message after it was signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// This many lines were added at the end.
    Lines(usize),
    Field(FieldChange),
}

/// What has to be true before a record may be published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// The client is a server that may send for the domain.
    KnownClient(IpAddr),
    /// As above. The domain had no record, so its other servers belong in it too.
    FirstRecord(IpAddr),
}

/// A record that makes the message pass. It can only be made by trying it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fix {
    name: String,
    draft: Draft,
    /// The records that have to go, because this one is in their place.
    replaces: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Draft {
    text: String,
    condition: Option<Condition>,
    /// Where the same record is published now, by mistake.
    elsewhere: Option<String>,
}

impl Draft {
    fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }
}

impl Fix {
    /// The name of the TXT record.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn text(&self) -> &str {
        &self.draft.text
    }

    pub fn replaces(&self) -> &[String] {
        &self.replaces
    }

    pub fn condition(&self) -> Option<&Condition> {
        self.draft.condition.as_ref()
    }

    pub fn elsewhere(&self) -> Option<&str> {
        self.draft.elsewhere.as_deref()
    }

    /// Checks the whole message again with the record in place.
    fn prove(case: &Case<'_>, dns: &dyn Dns, name: &str, draft: Draft) -> Option<Self> {
        if !name::is_name(name) {
            return None;
        }
        let printable = draft.text.bytes().all(|byte| matches!(byte, b' '..=b'~'));
        let texts = dns.texts(name).ok()?;
        if !printable || texts == [draft.text.as_bytes()] {
            return None;
        }
        let is_sender = draft.text.starts_with("v=spf1");
        let replaces = texts
            .iter()
            .filter(|text| !is_sender || sender_record::is_meant(text))
            .map(|text| String::from_utf8_lossy(text).into_owned())
            .collect();
        let changed = Changed {
            source: dns,
            name,
            text: &draft.text,
        };
        let judged = judge(case, &changed);
        let dmarc = judged.dmarc?;
        let passes = match dmarc.outcome {
            dmarc::Outcome::Pass => true,
            // Without a policy a receiver has only the proof itself.
            dmarc::Outcome::None => dmarc.found.is_none() && !dmarc.aligned.is_empty(),
            _ => false,
        };
        let about_policy = name.starts_with("_dmarc.");
        (passes && (!about_policy || dmarc.outcome == dmarc::Outcome::Pass)).then(|| Self {
            name: name.to_owned(),
            draft,
            replaces,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advice {
    pub cause: Cause,
    pub fix: Option<Fix>,
}

fn without(cause: Cause) -> Advice {
    Advice { cause, fix: None }
}

/// Finds the cause, and a record that takes it away when there is one.
pub fn advise(case: &Case<'_>, judged: &Judged, verdict: Verdict, dns: &dyn Dns) -> Advice {
    let (author, dmarc) = match (&case.author, &judged.dmarc) {
        (Author::One(author), Some(dmarc)) => (author, dmarc),
        (Author::Several, _) => return without(Cause::SeveralAuthors),
        _ => return without(Cause::NoAuthor),
    };
    let search = Search {
        case,
        judged,
        author,
        dmarc,
        dns,
    };
    match verdict {
        Verdict::Unknown => without(Cause::Unknown),
        Verdict::Pass => Advice {
            cause: Cause::NotHere,
            fix: search.missing_policy(),
        },
        Verdict::Fail => search.failure(),
    }
}

struct Search<'a> {
    case: &'a Case<'a>,
    judged: &'a Judged,
    author: &'a str,
    dmarc: &'a dmarc::Checked,
    dns: &'a dyn Dns,
}

impl Search<'_> {
    fn missing_policy(&self) -> Option<Fix> {
        if self.dmarc.outcome != dmarc::Outcome::None {
            return None;
        }
        policy_record::drafts(self.author, self.dmarc, self.dns)
            .into_iter()
            .find_map(|(name, draft)| Fix::prove(self.case, self.dns, &name, draft))
    }

    fn first(&self, name: &str, drafts: Vec<Draft>) -> Option<Fix> {
        drafts
            .into_iter()
            .find_map(|draft| Fix::prove(self.case, self.dns, name, draft))
    }

    /// Tries the causes from the surest to the least sure.
    fn failure(&self) -> Advice {
        let signatures = self.own_signatures();
        self.key(&signatures)
            .or_else(|| self.sender(&signatures))
            .or_else(|| self.exact())
            .or_else(|| self.untied())
            .unwrap_or_else(|| without(self.last(&signatures)))
    }

    /// The places of the signatures that would count if they were right.
    fn own_signatures(&self) -> Vec<usize> {
        let counts = |domain: &str| would_count(self.author, By::Dkim, domain, self.dns);
        let signatures = self.judged.dkim.iter().enumerate();
        signatures
            .filter(|(_, checked)| !checked.domain.is_empty() && counts(&checked.domain))
            .map(|(index, _)| index)
            .collect()
    }

    fn own_sender(&self) -> Option<&spf::Checked> {
        let checked = self.judged.spf.as_ref().ok()?;
        would_count(self.author, By::Spf, &checked.domain, self.dns).then_some(checked)
    }

    fn key(&self, signatures: &[usize]) -> Option<Advice> {
        signatures.iter().find_map(|&index| {
            let checked = &self.judged.dkim[index];
            let fix = self.first(&checked.key_name(), key_record::drafts(checked, self.dns))?;
            Some(Advice {
                cause: Cause::Signature {
                    index,
                    change: None,
                },
                fix: Some(fix),
            })
        })
    }

    fn sender(&self, signatures: &[usize]) -> Option<Advice> {
        let checked = self.own_sender()?;
        if let Some(address) = allowed_before(self.case, self.dns) {
            return Some(without(Cause::Forwarded(address)));
        }
        let border = &self.case.route.border;
        let mut drafts = sender_record::drafts(checked, border.client?, border, self.dns);
        if !signatures.is_empty() {
            // The domain signs its mail, so the signature is what has to be repaired. Another
            // server in the record would be a guess.
            drafts.retain(|draft| draft.condition.is_none());
        }
        let fix = self.first(&checked.domain, drafts)?;
        Some(Advice {
            cause: Cause::Sender,
            fix: Some(fix),
        })
    }

    fn exact(&self) -> Option<Advice> {
        let found = self.dmarc.found.as_ref()?;
        let drafts = policy_record::relaxed(&found.record.text);
        let fix = self.first(&dmarc::record_name(&found.domain), drafts)?;
        Some(Advice {
            cause: Cause::Exact(related(self.author, self.judged)),
            fix: Some(fix),
        })
    }

    fn untied(&self) -> Option<Advice> {
        let related = related(self.author, self.judged);
        if related.is_empty() {
            return None;
        }
        let (name, draft) = policy_record::first(self.author);
        if !self.dns.texts(&name).ok()?.is_empty() {
            // Which of the records there has to stay is not for a program to say.
            return None;
        }
        let fix = Fix::prove(self.case, self.dns, &name, draft)?;
        Some(Advice {
            cause: Cause::Untied(related),
            fix: Some(fix),
        })
    }

    fn last(&self, signatures: &[usize]) -> Cause {
        if let Some(&index) = signatures.first() {
            return signature(self.case, self.judged, index);
        }
        let others = others(self.judged);
        if !others.is_empty() {
            return Cause::OnlyOthers(others);
        }
        match self.own_sender() {
            Some(checked) if checked.outcome != spf::Outcome::None => Cause::Sender,
            _ => Cause::NoProof,
        }
    }
}

/// The proven domains that have the same registered domain as the author.
fn related(author: &str, judged: &Judged) -> Vec<String> {
    others(judged)
        .into_iter()
        .filter(|domain| name::same_owner(domain, author))
        .collect()
}

fn others(judged: &Judged) -> Vec<String> {
    let mut names: Vec<String> = crate::judge::proven(&judged.spf, &judged.dkim)
        .into_iter()
        .map(|proven| proven.domain)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// An address from an earlier step for which SPF passes. Such a step can be made up, so this is
/// a reason to give no advice about SPF, and never a reason to trust the message.
fn allowed_before(case: &Case<'_>, dns: &dyn Dns) -> Option<IpAddr> {
    case.route
        .earlier
        .iter()
        .take(MOST_EARLIER)
        .copied()
        .find(|&address| {
            spf_from(case, address, dns).is_ok_and(|spf| spf.outcome == spf::Outcome::Pass)
        })
}

fn signature(case: &Case<'_>, judged: &Judged, index: usize) -> Cause {
    let checked = &judged.dkim[index];
    let found = dkim::signatures(case.hashed.message).nth(index);
    let change = found.and_then(|(field, signature)| {
        let signature = signature.ok()?;
        match checked.reason {
            Some(Reason::BodyChanged) => {
                change::added_lines(&case.hashed, &signature).map(Change::Lines)
            }
            Some(Reason::FieldsChanged | Reason::KeyOrFields) => {
                let key = Key::parse(checked.record.as_deref()?).ok()?;
                change::of_fields(&case.hashed.message.fields, &signature, field, &key)
                    .map(Change::Field)
            }
            _ => None,
        }
    });
    Cause::Signature { index, change }
}
