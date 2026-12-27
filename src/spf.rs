use std::net::IpAddr;

use crate::dns::{Answer, Dns, Failure, Kind, Value};
use crate::name;

pub mod macros;
pub mod record;

use macros::{Spec, Values};
use record::{Directive, Mechanism, Qualifier, Record, Sizes, is_spf};

pub const MOST_LOOKUPS: usize = 10;
const MOST_VOIDS: usize = 2;
const MOST_HOSTS: usize = 10;
/// How far a count goes on after the limit, to say by how much it is passed.
const MOST_COUNTED: usize = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    PermError,
    /// It could not be found out here.
    Unknown,
}

impl Outcome {
    pub fn word(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::SoftFail => "softfail",
            Self::Neutral => "neutral",
            Self::None => "none",
            Self::PermError => "permerror",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    SeveralRecords {
        domain: String,
        records: Vec<String>,
    },
    Syntax {
        domain: String,
        term: String,
    },
    TooManyLookups,
    TooManyVoids,
    TooManyHosts {
        name: String,
    },
    /// An `include` or `redirect` names a domain that has no SPF record.
    NoRecord {
        domain: String,
        target: String,
    },
    /// The record asks for the part of the address before the `@`.
    Private {
        domain: String,
    },
    Dns {
        name: String,
        failure: Failure,
    },
}

/// Who handed the message over, and in whose name.
pub struct Sender<'a> {
    pub address: IpAddr,
    pub helo: &'a str,
    pub local: Option<&'a str>,
    pub domain: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub outcome: Outcome,
    pub domain: String,
    pub record: Option<String>,
    /// The term of the record that decided.
    pub term: Option<String>,
    pub lookups: usize,
    pub problem: Option<Problem>,
}

/// Checks whether the domain allows the address to send for it (RFC 7208).
pub fn check(sender: &Sender<'_>, dns: &dyn Dns) -> Checked {
    let mut run = Run {
        sender,
        dns,
        lookups: 0,
        voids: 0,
        term: None,
    };
    let result = if sender.domain.contains('.') {
        run.domain(sender.domain, true)
    } else {
        Ok(Outcome::None)
    };
    let record = match &result {
        Err(Stop(_, Problem::SeveralRecords { .. } | Problem::Dns { .. })) => None,
        _ => published(sender.domain, dns).ok().flatten(),
    };
    let (outcome, problem) = match result {
        Ok(outcome) => (outcome, None),
        Err(Stop(outcome, problem)) => (outcome, Some(problem)),
    };
    Checked {
        outcome,
        domain: sender.domain.to_owned(),
        record,
        term: run.term,
        lookups: run.lookups,
        problem,
    }
}

/// The only SPF record at a name.
pub fn published(domain: &str, dns: &dyn Dns) -> Result<Option<String>, Problem> {
    let texts = dns.texts(domain).map_err(|failure| Problem::Dns {
        name: domain.to_owned(),
        failure,
    })?;
    let mut records: Vec<String> = texts
        .iter()
        .filter(|text| is_spf(text))
        .map(|text| String::from_utf8_lossy(text).into_owned())
        .collect();
    if records.len() > 1 {
        let domain = domain.to_owned();
        return Err(Problem::SeveralRecords { domain, records });
    }
    Ok(records.pop())
}

struct Stop(Outcome, Problem);

impl From<Problem> for Stop {
    fn from(problem: Problem) -> Self {
        let outcome = match problem {
            Problem::Dns { .. } | Problem::Private { .. } => Outcome::Unknown,
            _ => Outcome::PermError,
        };
        Self(outcome, problem)
    }
}

fn wrong(problem: Problem) -> Stop {
    problem.into()
}

fn unknown(name: &str, failure: Failure) -> Stop {
    Problem::Dns {
        name: name.to_owned(),
        failure,
    }
    .into()
}

struct Run<'a> {
    sender: &'a Sender<'a>,
    dns: &'a dyn Dns,
    lookups: usize,
    voids: usize,
    term: Option<String>,
}

impl Run<'_> {
    fn domain(&mut self, domain: &str, top: bool) -> Result<Outcome, Stop> {
        if !name::is_name(domain) {
            return Ok(Outcome::None);
        }
        let Some(text) = published(domain, self.dns)? else {
            return Ok(Outcome::None);
        };
        let record = Record::parse(&text).map_err(|term| {
            wrong(Problem::Syntax {
                domain: domain.to_owned(),
                term,
            })
        })?;
        for directive in &record.directives {
            if self.matches(directive, domain)? {
                if top {
                    self.term = Some(directive.text.clone());
                }
                return Ok(match directive.qualifier {
                    Qualifier::Pass => Outcome::Pass,
                    Qualifier::Fail => Outcome::Fail,
                    Qualifier::SoftFail => Outcome::SoftFail,
                    Qualifier::Neutral => Outcome::Neutral,
                });
            }
        }
        let Some(target) = &record.redirect else {
            return Ok(Outcome::Neutral);
        };
        self.count()?;
        let target = self.expand(target, domain)?;
        match self.domain(&target, false)? {
            Outcome::None => Err(wrong(Problem::NoRecord {
                domain: domain.to_owned(),
                target,
            })),
            outcome => {
                if top {
                    self.term = Some(format!("redirect={target}"));
                }
                Ok(outcome)
            }
        }
    }

    fn matches(&mut self, directive: &Directive, domain: &str) -> Result<bool, Stop> {
        let address = self.sender.address;
        match &directive.mechanism {
            Mechanism::All => Ok(true),
            Mechanism::Four(network, size) => Ok(match address {
                IpAddr::V4(address) => agree(&address.octets(), &network.octets(), *size),
                IpAddr::V6(_) => false,
            }),
            Mechanism::Six(network, size) => Ok(match address {
                IpAddr::V6(address) => agree(&address.octets(), &network.octets(), *size),
                IpAddr::V4(_) => false,
            }),
            Mechanism::Include(target) => {
                self.count()?;
                let target = self.expand(target, domain)?;
                match self.domain(&target, false)? {
                    Outcome::Pass => Ok(true),
                    Outcome::None => Err(wrong(Problem::NoRecord {
                        domain: domain.to_owned(),
                        target,
                    })),
                    _ => Ok(false),
                }
            }
            Mechanism::Address(target, sizes) => {
                self.count()?;
                let name = self.target(target.as_ref(), domain)?;
                let found = self.addresses(&name)?;
                if found.is_empty() {
                    self.void()?;
                }
                Ok(found.iter().any(|&found| near(address, found, *sizes)))
            }
            Mechanism::Exchange(target, sizes) => {
                self.count()?;
                let name = self.target(target.as_ref(), domain)?;
                self.exchanges(&name, *sizes)
            }
            Mechanism::Pointer(target) => {
                self.count()?;
                let name = self.target(target.as_ref(), domain)?;
                if let Answer::NoData | Answer::NoName =
                    self.dns.ask(&name::reverse(address), Kind::Pointer)
                {
                    self.void()?;
                }
                let name = name.to_ascii_lowercase();
                let names = validated(address, self.dns);
                Ok(names.iter().any(|found| name::is_within(found, &name)))
            }
            Mechanism::Exists(target) => {
                self.count()?;
                let name = self.expand(target, domain)?;
                let found = self.ask(&name, Kind::Four)?.is_some();
                if !found {
                    self.void()?;
                }
                Ok(found)
            }
        }
    }

    fn exchanges(&mut self, name: &str, sizes: Sizes) -> Result<bool, Stop> {
        let Some(mut values) = self.ask(name, Kind::Exchange)? else {
            self.void()?;
            return Ok(false);
        };
        if values.len() > MOST_HOSTS {
            return Err(wrong(Problem::TooManyHosts {
                name: name.to_owned(),
            }));
        }
        values.sort_by_key(|value| match value {
            Value::Exchange(preference, _) => *preference,
            _ => 0,
        });
        for value in values {
            if let Value::Exchange(_, host) = value
                && self
                    .addresses(&host)?
                    .iter()
                    .any(|&found| near(self.sender.address, found, sizes))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn count(&mut self) -> Result<(), Stop> {
        self.lookups += 1;
        if self.lookups > MOST_LOOKUPS {
            return Err(wrong(Problem::TooManyLookups));
        }
        Ok(())
    }

    fn void(&mut self) -> Result<(), Stop> {
        self.voids += 1;
        if self.voids > MOST_VOIDS {
            return Err(wrong(Problem::TooManyVoids));
        }
        Ok(())
    }

    fn target(&self, spec: Option<&Spec>, domain: &str) -> Result<String, Stop> {
        spec.map_or_else(|| Ok(domain.to_owned()), |spec| self.expand(spec, domain))
    }

    fn expand(&self, spec: &Spec, domain: &str) -> Result<String, Stop> {
        let validated = if spec.uses_validated_name() {
            best_name(self.sender.address, domain, self.dns)
        } else {
            String::new()
        };
        let values = Values {
            address: self.sender.address,
            helo: self.sender.helo,
            local: self.sender.local,
            sender_domain: self.sender.domain,
            domain,
        };
        spec.expand(&values, &validated).map_err(|_| {
            Problem::Private {
                domain: domain.to_owned(),
            }
            .into()
        })
    }

    /// The records at a name, or nothing when there are none. A name that cannot exist has none.
    fn ask(&self, name: &str, kind: Kind) -> Result<Option<Vec<Value>>, Stop> {
        if !name::is_name(name) {
            return Ok(None);
        }
        match self.dns.ask(name, kind) {
            Answer::Found(values) => Ok(Some(values)),
            Answer::NoData | Answer::NoName => Ok(None),
            Answer::Failed(failure) => Err(unknown(name, failure)),
        }
    }

    fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, Stop> {
        let kind = if self.sender.address.is_ipv4() {
            Kind::Four
        } else {
            Kind::Six
        };
        Ok(plain(self.ask(name, kind)?.unwrap_or_default()))
    }
}

fn plain(values: Vec<Value>) -> Vec<IpAddr> {
    values
        .into_iter()
        .filter_map(|value| match value {
            Value::Address(address) => Some(address),
            _ => None,
        })
        .collect()
}

/// The host names of an address that lead back to it.
pub fn validated(address: IpAddr, dns: &dyn Dns) -> Vec<String> {
    let Answer::Found(names) = dns.ask(&name::reverse(address), Kind::Pointer) else {
        return Vec::new();
    };
    let kind = if address.is_ipv4() {
        Kind::Four
    } else {
        Kind::Six
    };
    names
        .into_iter()
        .take(MOST_HOSTS)
        .filter_map(|value| match value {
            Value::Name(name) if name::is_name(&name) => Some(name),
            _ => None,
        })
        .filter(|name| match dns.ask(name, kind) {
            Answer::Found(values) => plain(values).contains(&address),
            _ => false,
        })
        .collect()
}

fn best_name(address: IpAddr, domain: &str, dns: &dyn Dns) -> String {
    let names = validated(address, dns);
    let domain = domain.to_ascii_lowercase();
    names
        .iter()
        .find(|name| **name == domain)
        .or_else(|| names.iter().find(|name| name::is_within(name, &domain)))
        .or(names.first())
        .map_or_else(|| "unknown".to_owned(), Clone::clone)
}

fn near(one: IpAddr, other: IpAddr, sizes: Sizes) -> bool {
    match (one, other) {
        (IpAddr::V4(one), IpAddr::V4(other)) => agree(&one.octets(), &other.octets(), sizes.four),
        (IpAddr::V6(one), IpAddr::V6(other)) => agree(&one.octets(), &other.octets(), sizes.six),
        _ => false,
    }
}

fn agree(one: &[u8], other: &[u8], bits: u8) -> bool {
    let whole = usize::from(bits / 8);
    let rest = bits % 8;
    one[..whole] == other[..whole] && (rest == 0 || (one[whole] ^ other[whole]) >> (8 - rest) == 0)
}

/// What a record asks of every receiver, whatever the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cost {
    pub lookups: usize,
    /// The terms that cost lookups, each with what it costs.
    pub terms: Vec<(String, usize)>,
    pub problem: Option<Problem>,
}

/// Follows every `include` and `redirect` of a record and counts, as if no term matches.
pub fn cost(domain: &str, text: &str, dns: &dyn Dns) -> Cost {
    let mut count = Count {
        dns,
        lookups: 0,
        problem: None,
    };
    let mut terms = Vec::new();
    count.record(domain, text, &mut |term, lookups| {
        terms.push((term, lookups));
    });
    if count.lookups > MOST_LOOKUPS && count.problem.is_none() {
        count.problem = Some(Problem::TooManyLookups);
    }
    Cost {
        lookups: count.lookups,
        terms,
        problem: count.problem,
    }
}

struct Count<'a> {
    dns: &'a dyn Dns,
    lookups: usize,
    problem: Option<Problem>,
}

impl Count<'_> {
    fn record(&mut self, domain: &str, text: &str, seen: &mut dyn FnMut(String, usize)) {
        let record = match Record::parse(text) {
            Ok(record) => record,
            Err(term) => {
                self.found(Problem::Syntax {
                    domain: domain.to_owned(),
                    term,
                });
                return;
            }
        };
        let mut ends = false;
        for directive in &record.directives {
            let before = self.lookups;
            match &directive.mechanism {
                Mechanism::Four(..) | Mechanism::Six(..) => {}
                Mechanism::All => {
                    ends = true;
                    break;
                }
                Mechanism::Include(target) => self.follow(target, domain),
                _ => self.lookups += 1,
            }
            if self.lookups > before {
                seen(directive.text.clone(), self.lookups - before);
            }
        }
        if let Some(target) = &record.redirect
            && !ends
        {
            let before = self.lookups;
            self.follow(target, domain);
            let start = "redirect=";
            let term = text.split(' ').find(|term| {
                term.get(..start.len())
                    .is_some_and(|found| found.eq_ignore_ascii_case(start))
            });
            seen(term.unwrap_or(start).to_owned(), self.lookups - before);
        }
    }

    fn follow(&mut self, target: &Spec, domain: &str) {
        self.lookups += 1;
        if target.varies() || self.lookups > MOST_COUNTED {
            return;
        }
        let values = Values {
            address: IpAddr::from([0, 0, 0, 0]),
            helo: "",
            local: None,
            sender_domain: domain,
            domain,
        };
        let Ok(target) = target.expand(&values, "") else {
            return;
        };
        match published(&target, self.dns) {
            Ok(Some(text)) => self.record(&target, &text, &mut |_, _| {}),
            Ok(None) => self.found(Problem::NoRecord {
                domain: domain.to_owned(),
                target,
            }),
            Err(problem) => self.found(problem),
        }
    }

    fn found(&mut self, problem: Problem) {
        self.problem.get_or_insert(problem);
    }
}

#[cfg(test)]
mod tests;
