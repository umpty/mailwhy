use std::cell::RefCell;
use std::net::IpAddr;

use crate::dkim::change::{self, FieldChange};
use crate::dkim::key::Key;
use crate::dkim::{self, Reason};
use crate::dmarc::{self, By};
use crate::dns::{Answer, Changed, Dns, Kind, Value};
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
    /// SPF passes with a record that lets everybody send.
    OpenRecord,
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
    /// The message is one that the owner of the domain sent.
    OwnMessage,
}

/// The size of all TXT records at one name together, above which receivers can fail to get them.
const LARGEST_ANSWER: usize = 4096;
/// The pieces that a TXT record is made of (RFC 1035, 3.3).
const LONGEST_PIECE: usize = 255;

/// A record that makes the message pass, and that DNS accepts at its name. It can only be made by
/// trying it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fix {
    name: String,
    draft: Draft,
    /// The records that have to go, because this one is in their place.
    replaces: Vec<String>,
    /// What the old record asked for and this one does not.
    leaves_out: Vec<String>,
    /// All TXT records at the name together, in bytes.
    size: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Draft {
    text: String,
    condition: Option<Condition>,
    /// Where the same record is published now, by mistake.
    elsewhere: Option<String>,
    /// The record that this one was made from, when it is not at the same name.
    old: Option<String>,
    /// It allows a server that no record names yet.
    added: bool,
    /// A term of the old record that refuses the client now, and that this record goes in front of.
    overrules: Option<String>,
}

impl Draft {
    fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    fn own_message(self) -> Self {
        Self {
            condition: Some(Condition::OwnMessage),
            ..self
        }
    }

    fn is_sender(&self) -> bool {
        self.text.starts_with("v=spf1")
    }

    fn left_out(&self, replaces: &[String]) -> Vec<String> {
        let old = self.old.as_ref().map_or(replaces, std::slice::from_ref);
        let parts: fn(&str) -> Vec<String> = if self.is_sender() {
            sender_record::parts
        } else if policy_record::is_meant(&self.text) {
            policy_record::parts
        } else {
            key_record::parts
        };
        let new = parts(&self.text);
        let mut gone: Vec<String> = old.iter().flat_map(|text| parts(text)).collect();
        gone.retain(|part| !new.contains(part));
        gone.dedup();
        gone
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

    /// The refusal of the owner that this record overrules.
    pub fn overrules(&self) -> Option<&str> {
        self.draft.overrules.as_deref()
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

    pub fn leaves_out(&self) -> &[String] {
        &self.leaves_out
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// The strings that the record is made of.
    pub fn pieces(&self) -> Vec<&str> {
        let mut rest = self.text();
        let mut pieces = Vec::new();
        while let Some((piece, more)) = rest.split_at_checked(LONGEST_PIECE) {
            pieces.push(piece);
            rest = more;
        }
        if !rest.is_empty() || pieces.is_empty() {
            pieces.push(rest);
        }
        pieces
    }

    /// Checks the whole message again with the record in place. The name has no alias.
    fn prove(case: &Case<'_>, dns: &dyn Dns, name: &str, draft: Draft) -> Option<Self> {
        if !name::is_name(name) {
            return None;
        }
        let printable = draft.text.bytes().all(|byte| matches!(byte, b' '..=b'~'));
        let texts = dns.texts(name).ok()?;
        if !printable || texts == [draft.text.as_bytes()] {
            return None;
        }
        let (gone, mut texts): (Vec<Vec<u8>>, Vec<Vec<u8>>) = texts
            .into_iter()
            .partition(|text| !draft.is_sender() || sender_record::is_meant(text));
        texts.push(draft.text.as_bytes().to_vec());
        let size = texts.iter().map(Vec::len).sum();
        if size > LARGEST_ANSWER {
            return None;
        }
        let changed = Changed {
            source: dns,
            name,
            texts,
        };
        let judged = judge(case, &changed);
        if judged.verdict() != Verdict::Pass {
            return None;
        }
        let dmarc = judged.dmarc?;
        let passes = match dmarc.outcome {
            dmarc::Outcome::Pass => true,
            // Without a policy a receiver has only the proof itself.
            dmarc::Outcome::None => dmarc.found.is_none() && !dmarc.aligned.is_empty(),
            _ => false,
        };
        let about_policy = name.starts_with("_dmarc.");
        let replaces: Vec<String> = gone
            .iter()
            .map(|text| String::from_utf8_lossy(text).into_owned())
            .collect();
        (passes && (!about_policy || dmarc.outcome == dmarc::Outcome::Pass)).then(|| Self {
            name: name.to_owned(),
            leaves_out: draft.left_out(&replaces),
            draft,
            replaces,
            size,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advice {
    pub cause: Cause,
    pub fix: Option<Fix>,
    /// The name where a record would help and cannot be, and the name it is an alias of.
    pub alias: Option<(String, String)>,
}

fn without(cause: Cause) -> Advice {
    Advice {
        cause,
        fix: None,
        alias: None,
    }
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
        blocked: RefCell::default(),
    };
    let mut advice = match verdict {
        Verdict::Unknown => without(Cause::Unknown),
        Verdict::Pass => Advice {
            fix: search.missing_policy(),
            ..without(Cause::NotHere)
        },
        Verdict::Fail if search.open_record() => without(Cause::OpenRecord),
        Verdict::Fail => search.failure(),
    };
    if advice.fix.is_none() {
        advice.alias = search.blocked.take();
    }
    advice
}

struct Search<'a> {
    case: &'a Case<'a>,
    judged: &'a Judged,
    author: &'a str,
    dmarc: &'a dmarc::Checked,
    dns: &'a dyn Dns,
    /// The first alias in the way of a record.
    blocked: RefCell<Option<(String, String)>>,
}

impl Search<'_> {
    /// The SPF record of a domain that would count lets everybody send, so it is wrong whether
    /// this message passes it or not.
    fn open_record(&self) -> bool {
        let Ok(spf) = &self.judged.spf else {
            return false;
        };
        let opens = match spf.outcome {
            spf::Outcome::Pass
            | spf::Outcome::Fail
            | spf::Outcome::SoftFail
            | spf::Outcome::Neutral => self.judged.everybody,
            spf::Outcome::PermError => spf.record.as_deref().is_some_and(|record| {
                self.judged.everybody
                    || sender_record::opens_when_repaired(&spf.domain, record, self.dns)
            }),
            _ => false,
        };
        opens && would_count(self.author, By::Spf, &spf.domain, self.dns)
    }

    fn missing_policy(&self) -> Option<Fix> {
        if self.dmarc.outcome != dmarc::Outcome::None {
            return None;
        }
        policy_record::drafts(self.author, self.dmarc, self.dns)
            .into_iter()
            .find_map(|(name, draft)| self.first(&name, vec![draft]))
    }

    /// The first draft that is proven. A name with an alias holds no other record (RFC 1034,
    /// 3.6.2), and what is found there belongs to the owner of the other name.
    fn first(&self, name: &str, drafts: Vec<Draft>) -> Option<Fix> {
        if drafts.is_empty() || !name::is_name(name) {
            return None;
        }
        match self.dns.ask(name, Kind::Alias) {
            Answer::NoData | Answer::NoName => drafts
                .into_iter()
                .find_map(|draft| Fix::prove(self.case, self.dns, name, draft)),
            Answer::Found(values) => {
                let target = values.into_iter().find_map(|value| match value {
                    Value::Name(target) => Some(target),
                    _ => None,
                });
                let alias = target.map(|target| (name.to_owned(), target));
                self.blocked.borrow_mut().get_or_insert(alias?);
                None
            }
            Answer::Failed(_) => None,
        }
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
                fix: Some(fix),
                ..without(Cause::Signature {
                    index,
                    change: None,
                })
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
            drafts.retain(|draft| !draft.added);
        }
        let fix = self.first(&checked.domain, drafts);
        let blocked = signatures.is_empty() && self.blocked.borrow().is_some();
        (fix.is_some() || blocked).then(|| Advice {
            fix,
            ..without(Cause::Sender)
        })
    }

    fn exact(&self) -> Option<Advice> {
        let found = self.dmarc.found.as_ref()?;
        let drafts = policy_record::relaxed(&found.record.text);
        let fix = self.first(&dmarc::record_name(&found.domain), drafts)?;
        Some(Advice {
            fix: Some(fix),
            ..without(Cause::Exact(related(self.author, self.judged)))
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
        let fix = self.first(&name, vec![draft.own_message()])?;
        Some(Advice {
            fix: Some(fix),
            ..without(Cause::Untied(related))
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
        .filter(|proven| proven.by == By::Dkim || !judged.everybody)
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
