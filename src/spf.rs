use std::net::IpAddr;

use crate::dns::{Answer, Dns, Failure, Kind, Value};
use crate::name;

pub mod macros;
pub mod record;

use macros::{Gap, Spec, Values};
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
    /// The record asks what the client called itself, and the message does not show that.
    Nameless {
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
    /// What the client called itself, when that is known.
    pub helo: Option<&'a str>,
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
            Problem::Dns { .. } | Problem::Private { .. } | Problem::Nameless { .. } => {
                Outcome::Unknown
            }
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
        spec.expand(&values, &validated).map_err(|gap| {
            let domain = domain.to_owned();
            wrong(match gap {
                Gap::Private => Problem::Private { domain },
                Gap::Helo => Problem::Nameless { domain },
            })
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
    /// Hosts in the record that do not exist.
    pub gone: Vec<String>,
}

/// Follows every `include` and `redirect` of a record and counts, as if no term matches.
pub fn cost(domain: &str, text: &str, dns: &dyn Dns) -> Cost {
    let mut count = Count::new(dns);
    let mut terms = Vec::new();
    count.record(domain, text, &mut |term, lookups| {
        terms.push((term, lookups));
    });
    if count.lookups > MOST_LOOKUPS {
        count.found(Problem::TooManyLookups);
    } else {
        for (name, kind) in std::mem::take(&mut count.hosts) {
            if let Answer::NoData | Answer::NoName = dns.ask(&name, kind) {
                count.gone.push(name);
            }
        }
        if count.gone.len() > MOST_VOIDS {
            count.found(Problem::TooManyVoids);
        }
    }
    Cost {
        lookups: count.lookups,
        terms,
        problem: count.problem,
        gone: count.gone,
    }
}

/// Whether a record lets about everybody send: by a passing `all`, by networks that together are
/// more than any owner has, or by a condition that always holds. The records it refers to count.
pub fn allows_everybody(domain: &str, text: &str, dns: &dyn Dns) -> bool {
    /// A half of a /4 is more than any one organization has.
    const MOST_FOUR: u64 = 1 << 27;
    /// A /12 of version 6, counted in networks of 64 bits.
    const MOST_SIX: u64 = 1 << 52;
    let mut count = Count::new(dns);
    count.record(domain, text, &mut |_, _| {});
    count.everybody
        || covered(&mut count.four) > MOST_FOUR
        || covered(&mut count.six) > MOST_SIX
        || passes_strangers(domain, text, dns)
}

/// Addresses that no mail server has: in a block that is kept back, or not given out. A record that
/// lets one of them send, whatever the macros and the records it refers to do, lets everybody send.
const NOBODY: [&str; 5] = [
    "240.13.57.99",
    "198.19.201.5",
    "255.77.88.99",
    "3fff:abc:1::7",
    "100:0:0:1::9",
];

/// Asks the record the way a receiver would for addresses that nobody uses, with the domain of
/// the sender as the name that the client gave itself, as a stranger can choose it.
fn passes_strangers(domain: &str, text: &str, dns: &dyn Dns) -> bool {
    let changed = crate::dns::Changed {
        source: dns,
        name: domain,
        texts: vec![text.as_bytes().to_vec()],
    };
    NOBODY.iter().any(|address| {
        let sender = Sender {
            address: address.parse().expect("an address"),
            helo: Some(domain),
            local: Some("postmaster"),
            domain,
        };
        check(&sender, &changed).outcome == Outcome::Pass
    })
}

/// How much a list of ranges covers together. The end of a range is the first place after it.
fn covered(ranges: &mut [(u64, u64)]) -> u64 {
    ranges.sort_unstable();
    let (mut total, mut reached) = (0, 0);
    for &(start, end) in ranges.iter() {
        total += end.saturating_sub(start.max(reached));
        reached = reached.max(end);
    }
    total
}

/// The places from the first address of a network to the one after the last.
fn range(start: u64, width: u32, size: u8) -> (u64, u64) {
    let places = 1_u64
        .checked_shl(width.saturating_sub(u32::from(size)))
        .unwrap_or(u64::MAX);
    let start = start - start % places;
    (start, start.saturating_add(places))
}

struct Count<'a> {
    dns: &'a dyn Dns,
    lookups: usize,
    problem: Option<Problem>,
    hosts: Vec<(String, Kind)>,
    gone: Vec<String>,
    /// A match at this place lets the client send.
    passes: bool,
    everybody: bool,
    four: Vec<(u64, u64)>,
    /// By the first 64 bits.
    six: Vec<(u64, u64)>,
}

impl<'a> Count<'a> {
    fn new(dns: &'a dyn Dns) -> Self {
        Self {
            dns,
            lookups: 0,
            problem: None,
            hosts: Vec::new(),
            gone: Vec::new(),
            passes: true,
            everybody: false,
            four: Vec::new(),
            six: Vec::new(),
        }
    }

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
            let outer = self.passes;
            self.passes &= directive.qualifier == Qualifier::Pass;
            match &directive.mechanism {
                Mechanism::Four(address, size) if self.passes => {
                    self.four
                        .push(range(u64::from(u32::from(*address)), 32, *size));
                }
                Mechanism::Six(address, size) if self.passes => {
                    let start = u128::from(*address) >> 64;
                    self.six
                        .push(range(u64::try_from(start).unwrap_or(0), 64, *size));
                }
                Mechanism::Four(..) | Mechanism::Six(..) => {}
                Mechanism::All => {
                    self.everybody |= self.passes;
                    self.passes = outer;
                    ends = true;
                    break;
                }
                Mechanism::Include(target) => self.follow(target, domain),
                Mechanism::Address(target, sizes) => {
                    self.host(target.as_ref(), domain, Kind::Four, *sizes);
                }
                Mechanism::Exchange(target, sizes) => {
                    self.host(target.as_ref(), domain, Kind::Exchange, *sizes);
                }
                Mechanism::Exists(target) => {
                    self.lookups += 1;
                    if let Some(name) = Self::fixed(Some(target), domain) {
                        // The same answer for every client is no condition.
                        self.everybody |= self.passes
                            && matches!(self.dns.ask(&name, Kind::Four), Answer::Found(_));
                        self.hosts.push((name, Kind::Four));
                    }
                }
                Mechanism::Pointer(_) => self.lookups += 1,
            }
            self.passes = outer;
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

    fn host(&mut self, target: Option<&Spec>, domain: &str, kind: Kind, sizes: Sizes) {
        /// Nobody has this many neighbours that he can vouch for.
        const WIDEST: Sizes = Sizes { four: 5, six: 12 };
        self.lookups += 1;
        self.everybody |= self.passes && (sizes.four < WIDEST.four || sizes.six < WIDEST.six);
        self.hosts
            .extend(Self::fixed(target, domain).map(|name| (name, kind)));
    }

    /// The name that a term stands for, when it is the same for every message.
    fn fixed(target: Option<&Spec>, domain: &str) -> Option<String> {
        let Some(target) = target else {
            return Some(domain.to_owned());
        };
        let values = Values {
            address: IpAddr::from([0, 0, 0, 0]),
            helo: None,
            local: None,
            sender_domain: domain,
            domain,
        };
        if target.varies() {
            return None;
        }
        target
            .expand(&values, "")
            .ok()
            .filter(|name| name::is_name(name))
    }

    fn follow(&mut self, target: &Spec, domain: &str) {
        self.lookups += 1;
        if self.lookups > MOST_COUNTED {
            return;
        }
        let Some(target) = Self::fixed(Some(target), domain) else {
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
