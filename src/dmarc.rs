use crate::dns::{Answer, Dns, Failure, Kind};
use crate::name;
use crate::tags::is_space;

const MOST_LABELS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Policy {
    None,
    Quarantine,
    Reject,
}

impl Policy {
    pub fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [Self::None, Self::Quarantine, Self::Reject]
            .into_iter()
            .find(|policy| text.eq_ignore_ascii_case(policy.word()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub text: String,
    tags: Vec<(String, String)>,
}

impl Record {
    /// Reads a record (RFC 9989, 4.8). Parts that are wrong are left out, as the standard asks.
    /// Returns nothing when the text does not start with the version.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let text = String::from_utf8_lossy(text).into_owned();
        let mut tags: Vec<(String, String)> = Vec::new();
        for (index, part) in text.split(';').enumerate() {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            let (name, value) = (name.trim_matches(is_space), value.trim_matches(is_space));
            let starts = text.starts_with(['v', 'V']);
            if index == 0 && !(starts && name.eq_ignore_ascii_case("v") && value == "DMARC1") {
                return None;
            }
            // Names are case sensitive (RFC 6376, 3.2), so `P=` is another tag than `p=`.
            if !tags.iter().any(|(known, _)| known == name) {
                tags.push((name.to_owned(), value.to_owned()));
            }
        }
        Some(Self { text, tags })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }

    fn is(&self, name: &str, value: &str) -> bool {
        self.get(name)
            .is_some_and(|found| found.eq_ignore_ascii_case(value))
    }

    pub fn exact_dkim(&self) -> bool {
        self.is("adkim", "s")
    }

    pub fn exact_spf(&self) -> bool {
        self.is("aspf", "s")
    }

    pub fn testing(&self) -> bool {
        self.is("t", "y")
    }

    fn reports(&self) -> bool {
        self.get("rua").is_some_and(|list| {
            list.split(',').any(|address| {
                let address = address.trim_matches(is_space);
                address
                    .split_once(':')
                    .is_some_and(|(scheme, rest)| !scheme.is_empty() && !rest.is_empty())
            })
        })
    }

    /// The policy for the domain itself or for a name below it, or nothing when the record cannot
    /// be used (RFC 9989, 4.10.1).
    pub fn policy(&self, target: Target) -> Option<Policy> {
        let read = |name: &str| match self.get(name) {
            None => Ok(None),
            Some(value) => Policy::parse(value).map(Some).ok_or(()),
        };
        let (own, below, missing) = (read("p"), read("sp"), read("np"));
        let (Ok(own), Ok(below), Ok(missing)) = (own, below, missing) else {
            return self.reports().then_some(Policy::None);
        };
        let Some(own) = own else {
            return self.reports().then_some(Policy::None);
        };
        Some(match target {
            Target::Domain => own,
            Target::Below => below.unwrap_or(own),
            Target::Missing => missing.or(below).unwrap_or(own),
        })
    }
}

/// Which of the policies in a record applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Domain,
    Below,
    /// A name below the domain that does not exist in DNS.
    Missing,
}

/// A domain that a check has proven, with how it was proven.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proven {
    pub by: By,
    pub domain: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    Spf,
    Dkim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    /// No record applies, so nothing is asked of a receiver.
    None,
    Unknown,
}

impl Outcome {
    pub fn word(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The domain that has the record.
    pub domain: String,
    pub record: Record,
    pub policy: Option<Policy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub outcome: Outcome,
    pub found: Option<Found>,
    /// The organization that the domain in `From` belongs to.
    pub organization: String,
    /// The proven domains that belong to the one in `From`. Filled in without a record too.
    pub aligned: Vec<Proven>,
    /// Domains that the author has at `_dmarc` more than one record for.
    pub several: Vec<String>,
    pub failure: Option<(String, Failure)>,
}

/// Which way to find the organization of a domain.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Rules {
    /// Asks DNS at every level (RFC 9989).
    Walk,
    /// Uses the Public Suffix List (RFC 7489), as many receivers still do.
    List,
}

struct Walked {
    /// From the longest name to the shortest.
    records: Vec<(String, Record)>,
    several: Vec<String>,
}

pub fn record_name(domain: &str) -> String {
    format!("_dmarc.{domain}")
}

type Failed = (String, Failure);

/// The records at one name. Several at once count as none.
fn at(domain: &str, dns: &dyn Dns, several: &mut Vec<String>) -> Result<Option<Record>, Failed> {
    let name = record_name(domain);
    if !name::is_name(&name) {
        return Ok(None);
    }
    let texts = dns.texts(&name).map_err(|failure| (name, failure))?;
    let mut records: Vec<Record> = texts
        .iter()
        .filter_map(|text| Record::parse(text))
        .collect();
    if records.len() > 1 {
        several.push(domain.to_owned());
        return Ok(None);
    }
    Ok(records.pop())
}

/// Asks at the domain and at its parents, at most eight times (RFC 9989, 4.10).
fn walk(domain: &str, dns: &dyn Dns) -> Result<Walked, Failed> {
    let labels: Vec<&str> = domain.split('.').collect();
    let mut walked = Walked {
        records: Vec::new(),
        several: Vec::new(),
    };
    let first_parent = if labels.len() < MOST_LABELS {
        1
    } else {
        labels.len() - MOST_LABELS + 1
    };
    for start in std::iter::once(0).chain(first_parent..labels.len()) {
        let name = labels[start..].join(".");
        if let Some(record) = at(&name, dns, &mut walked.several)? {
            let ends = record.is("psd", "n") || record.is("psd", "y");
            walked.records.push((name, record));
            if ends {
                break;
            }
        }
    }
    Ok(walked)
}

/// The organization that a walk leads to (RFC 9989, 4.10.2).
fn organization(domain: &str, walked: &Walked) -> String {
    for (name, record) in &walked.records {
        if record.is("psd", "n") {
            return name.clone();
        }
        if record.is("psd", "y") && name != domain {
            let below = domain.len() - name.len() - 1;
            let start = domain[..below].rfind('.').map_or(0, |dot| dot + 1);
            return domain[start..].to_owned();
        }
    }
    walked
        .records
        .last()
        .map_or_else(|| domain.to_owned(), |(name, _)| name.clone())
}

struct Finder<'a> {
    rules: Rules,
    dns: &'a dyn Dns,
}

impl Finder<'_> {
    fn organization(&self, domain: &str) -> Result<String, Failed> {
        match self.rules {
            Rules::List => Ok(name::registered(domain)),
            Rules::Walk => Ok(organization(domain, &walk(domain, self.dns)?)),
        }
    }

    /// The record that applies to a domain, the organization, and the names with several records.
    fn policy(&self, author: &str) -> Result<(Option<Found>, String, Vec<String>), Failed> {
        let mut several = Vec::new();
        let (record, organization) = match self.rules {
            Rules::List => {
                let organization = name::registered(author);
                let mut record = at(author, self.dns, &mut several)?;
                let mut domain = author;
                if record.is_none() && organization != author {
                    record = at(&organization, self.dns, &mut several)?;
                    domain = &organization;
                }
                (
                    record.map(|record| (domain.to_owned(), record)),
                    organization,
                )
            }
            Rules::Walk => {
                let walked = walk(author, self.dns)?;
                let organization = organization(author, &walked);
                let find = |wanted: &str| {
                    walked
                        .records
                        .iter()
                        .find(|(name, _)| name == wanted)
                        .cloned()
                };
                let suffix = || {
                    let (name, record) = walked.records.last()?;
                    record
                        .is("psd", "y")
                        .then(|| (name.clone(), record.clone()))
                };
                let record = find(author).or_else(|| find(&organization)).or_else(suffix);
                several = walked.several;
                (record, organization)
            }
        };
        let Some((domain, record)) = record else {
            return Ok((None, organization, several));
        };
        let target = if domain == author {
            Target::Domain
        } else if record.get("np").is_some() && !exists(author, self.dns)? {
            Target::Missing
        } else {
            Target::Below
        };
        let policy = record.policy(target);
        Ok((
            Some(Found {
                domain,
                record,
                policy,
            }),
            organization,
            several,
        ))
    }
}

/// Whether DNS knows the name at all (RFC 9989, 3.2.13).
fn exists(domain: &str, dns: &dyn Dns) -> Result<bool, Failed> {
    match dns.ask(domain, Kind::Four) {
        Answer::Found(_) | Answer::NoData => Ok(true),
        Answer::NoName => Ok(false),
        Answer::Failed(failure) => Err((domain.to_owned(), failure)),
    }
}

/// Compares the domain in `From` with the proven ones, by the record of its owner.
pub fn check(author: &str, proven: &[Proven], rules: Rules, dns: &dyn Dns) -> Checked {
    let mut checked = Checked {
        outcome: Outcome::Unknown,
        found: None,
        organization: author.to_owned(),
        aligned: Vec::new(),
        several: Vec::new(),
        failure: None,
    };
    let finder = Finder { rules, dns };
    match finder.policy(author) {
        Ok((found, organization, several)) => {
            checked.found = found;
            checked.organization = organization;
            checked.several = several;
        }
        Err(failure) => {
            checked.failure = Some(failure);
            return checked;
        }
    }
    let record = checked.found.as_ref().map(|found| &found.record);
    for one in proven {
        let exact = record.is_some_and(|record| match one.by {
            By::Spf => record.exact_spf(),
            By::Dkim => record.exact_dkim(),
        });
        let aligned = one.domain == author
            || (!exact
                && match finder.organization(&one.domain) {
                    Ok(organization) => organization == checked.organization,
                    Err(failure) => {
                        checked.failure = Some(failure);
                        false
                    }
                });
        if aligned {
            checked.aligned.push(one.clone());
        }
    }
    let applies = checked
        .found
        .as_ref()
        .is_some_and(|found| found.policy.is_some());
    checked.outcome = match (applies, checked.aligned.is_empty()) {
        (false, _) => Outcome::None,
        (true, false) => Outcome::Pass,
        (true, true) if checked.failure.is_some() => Outcome::Unknown,
        (true, true) => Outcome::Fail,
    };
    if !checked.aligned.is_empty() {
        checked.failure = None;
    }
    checked
}

#[cfg(test)]
mod tests;
