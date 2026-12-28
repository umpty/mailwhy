use std::net::IpAddr;

use jiff::Timestamp;

use crate::address;
use crate::dkim::{self, Hashed};
use crate::dmarc::{self, By, Proven, Rules};
use crate::dns::{Answer, Dns, Failure, Kind, Value};
use crate::message::Message;
use crate::name;
use crate::route::{Envelope, Route};
use crate::{arc, spf};

/// The domain that a reader sees as the sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Author {
    One(String),
    /// More than one domain, or more than one `From`.
    Several,
    /// No `From`, or one that programs read in different ways.
    Unreadable,
}

impl Author {
    pub fn of(message: &Message) -> Self {
        let mut fields = message.all("From");
        let Some(field) = fields.next() else {
            return Self::Unreadable;
        };
        if fields.next().is_some() {
            return Self::Several;
        }
        let Some(addresses) = address::list(&field.text()) else {
            return Self::Unreadable;
        };
        let mut domains: Vec<String> = addresses
            .into_iter()
            .map(|address| address.domain)
            .collect();
        domains.dedup();
        if domains.len() == 1 {
            Self::One(domains.remove(0))
        } else {
            Self::Several
        }
    }
}

/// Everything about a message that does not depend on DNS.
pub struct Case<'a> {
    pub hashed: Hashed<'a>,
    pub author: Author,
    pub route: Route,
    /// When the message arrived, or now when that is not known.
    pub at: Timestamp,
    /// Name servers may see the part of the envelope sender before the `@`.
    pub reveal: bool,
}

/// Why SPF could not be checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    Client,
    Envelope,
    Helo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judged {
    pub spf: Result<spf::Checked, Missing>,
    pub dkim: Vec<dkim::Checked>,
    pub arc: arc::Checked,
    /// Nothing when there is not exactly one author.
    pub dmarc: Option<dmarc::Checked>,
    /// A check that could not be made may still have proven the author.
    pub open: bool,
    /// The SPF record lets everybody send, so that it passes proves nothing.
    pub everybody: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The domain in `From` is proven by its own SPF or DKIM.
    Pass,
    Fail,
    Unknown,
}

impl Verdict {
    pub fn word(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }
}

/// Makes every check on a message.
pub fn judge(case: &Case<'_>, dns: &dyn Dns) -> Judged {
    let spf = check_spf(case, dns);
    let dkim = dkim::check(&case.hashed, case.at, dns);
    let arc = arc::check(&case.hashed, case.at, dns);
    let everybody = spf.as_ref().is_ok_and(|spf| {
        let record = spf.record.as_deref().unwrap_or_default();
        spf.outcome == spf::Outcome::Pass && spf::allows_everybody(&spf.domain, record, dns)
    });
    let mut judged = Judged {
        everybody,
        spf,
        dkim,
        arc,
        dmarc: None,
        open: false,
    };
    if let Author::One(author) = &case.author {
        let mut dmarc = dmarc::check(author, &proven(&judged.spf, &judged.dkim), Rules::Walk, dns);
        let skipped = case.hashed.message.all("DKIM-Signature").count() > judged.dkim.len();
        judged.open = skipped || is_open(author, &judged.spf, &judged.dkim, dns);
        if dmarc.outcome == dmarc::Outcome::Fail && judged.open {
            dmarc.outcome = dmarc::Outcome::Unknown;
        }
        judged.dmarc = Some(dmarc);
    }
    judged
}

/// Whether a check that could not be made may still have proven the author.
fn is_open(
    author: &str,
    spf: &Result<spf::Checked, Missing>,
    dkim: &[dkim::Checked],
    dns: &dyn Dns,
) -> bool {
    let sender = spf.as_ref().map_or(true, |spf| {
        spf.outcome == spf::Outcome::Unknown && would_count(author, By::Spf, &spf.domain, dns)
    });
    sender
        || dkim.iter().any(|dkim| {
            dkim.outcome == dkim::Outcome::Unknown
                && would_count(author, By::Dkim, &dkim.domain, dns)
        })
}

/// The domains that a check has proven.
pub fn proven(spf: &Result<spf::Checked, Missing>, dkim: &[dkim::Checked]) -> Vec<Proven> {
    let sender = spf
        .iter()
        .filter(|spf| spf.outcome == spf::Outcome::Pass)
        .map(|spf| Proven {
            by: By::Spf,
            domain: spf.domain.to_ascii_lowercase(),
        });
    let signers = dkim
        .iter()
        .filter(|dkim| dkim.outcome == dkim::Outcome::Pass)
        .map(|dkim| Proven {
            by: By::Dkim,
            domain: dkim.domain.clone(),
        });
    sender.chain(signers).collect()
}

fn check_spf(case: &Case<'_>, dns: &dyn Dns) -> Result<spf::Checked, Missing> {
    let address = case.route.border.client.ok_or(Missing::Client)?;
    spf_from(case, address, dns)
}

/// SPF as it would have been for another client.
pub fn spf_from(case: &Case<'_>, address: IpAddr, dns: &dyn Dns) -> Result<spf::Checked, Missing> {
    let helo = case.route.border.helo.as_deref();
    let helo = helo.filter(|helo| !helo.is_empty());
    let (local, domain) = match case.route.envelope.as_ref().ok_or(Missing::Envelope)? {
        Envelope::Address(sender) => (sender.local.as_str(), sender.domain.as_str()),
        Envelope::Empty => ("postmaster", helo.ok_or(Missing::Helo)?),
    };
    let sender = spf::Sender {
        address,
        helo,
        local: case.reveal.then_some(local),
        domain,
    };
    Ok(spf::check(&sender, dns))
}

/// Whether a domain would count for the author if it were proven.
pub fn would_count(author: &str, by: By, domain: &str, dns: &dyn Dns) -> bool {
    let proven = [Proven {
        by,
        domain: domain.to_owned(),
    }];
    !dmarc::check(author, &proven, Rules::Walk, dns)
        .aligned
        .is_empty()
}

impl Judged {
    pub fn verdict(&self) -> Verdict {
        let Some(dmarc) = &self.dmarc else {
            return Verdict::Fail;
        };
        match dmarc.outcome {
            dmarc::Outcome::Unknown => Verdict::Unknown,
            _ if dmarc
                .aligned
                .iter()
                .any(|one| one.by == By::Dkim || !self.everybody) =>
            {
                Verdict::Pass
            }
            _ if !dmarc.aligned.is_empty() => Verdict::Fail,
            dmarc::Outcome::None if dmarc.failure.is_some() || self.open => Verdict::Unknown,
            _ => Verdict::Fail,
        }
    }
}

/// Whether the address of the client has a name that leads back to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reverse {
    Name(String),
    /// It has this name, which does not lead back.
    OneWay(String),
    None,
    Unknown(Failure),
}

pub fn reverse(address: IpAddr, dns: &dyn Dns) -> Reverse {
    let names = match dns.ask(&name::reverse(address), Kind::Pointer) {
        Answer::Found(names) => names,
        Answer::NoData | Answer::NoName => return Reverse::None,
        Answer::Failed(failure) => return Reverse::Unknown(failure),
    };
    if let Some(name) = spf::validated(address, dns).into_iter().next() {
        return Reverse::Name(name);
    }
    let kind = if address.is_ipv4() {
        Kind::Four
    } else {
        Kind::Six
    };
    for value in names {
        if let Value::Name(name) = value {
            return match dns.ask(&name, kind) {
                Answer::Failed(failure) => Reverse::Unknown(failure),
                _ => Reverse::OneWay(name),
            };
        }
    }
    Reverse::None
}
