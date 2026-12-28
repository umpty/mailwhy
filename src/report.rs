use std::net::IpAddr;

use jiff::Timestamp;

use crate::advice::{Advice, advise};
use crate::claims::Claims;
use crate::dkim::{self, Hashed};
use crate::dmarc::{self, Rules};
use crate::dns::Dns;
use crate::judge::{Author, Case, Judged, Reverse, Verdict, judge, proven, reverse};
use crate::message::Message;
use crate::name;
use crate::route::{self, Border, Envelope, Given};
use crate::spf::{self, Cost, Problem};

pub mod json;
pub mod text;
pub mod words;

const DAYS_THAT_COUNT: i64 = 7;
const SECONDS_A_DAY: i64 = 24 * 60 * 60;

/// Everything that is said about one message.
pub struct Report {
    pub author: Author,
    pub border: Border,
    /// The domain on the envelope. Nothing when the message does not tell, and empty for `<>`.
    pub envelope: Option<String>,
    pub judged: Judged,
    pub claims: Option<Claims>,
    pub not_believed: bool,
    pub reverse: Option<Reverse>,
    pub verdict: Verdict,
    pub advice: Advice,
    /// What the SPF record costs, when it asks for too much.
    pub cost: Option<Cost>,
    /// The first public address from before the client. Anybody can have written it.
    pub earlier: Option<IpAddr>,
    pub notes: Vec<Note>,
}

/// What the reader has to know next to the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// The message arrived this many days ago.
    Old(i64),
    NoArrival,
    /// It is not certain which of these is the client, or none of them is shown.
    UncertainClient(Vec<IpAddr>, bool, bool),
    /// The DNS answers come from a file.
    Recorded,
    /// Only the checks of the author are made here.
    NotTheWholeStory,
    /// This many signatures were not checked.
    MoreSignatures(usize),
    /// The message has signatures of a later version, which are not checked.
    LaterSignatures,
    /// The receiver found something else for a method: its result and ours.
    SaidOtherwise(&'static str, String, &'static str),
    /// Receivers that still use the Public Suffix List come to another result.
    OlderRules(dmarc::Outcome),
    /// A signature covers only a given length of the body, which leaves this much open.
    Unsigned(String, u64),
    TestKey(String),
    NoHostName(IpAddr),
    HostNameOneWay(IpAddr, String),
    HostNameUnknown(IpAddr),
    /// There are fields that claim results, and the receiver did not write them.
    NotBelieved,
    SeveralPolicies(String),
    /// A record is there, and nothing in it can be used.
    UnusablePolicy(String),
}

pub struct Options {
    pub given: Given,
    pub reveal: bool,
    pub now: Timestamp,
    /// The answers come from a file, and not from DNS as it is now.
    pub recorded: bool,
}

/// Checks a message and explains the result.
pub fn report(message: &Message, options: &Options, dns: &dyn Dns) -> Report {
    let restored = message.body_before_mailbox();
    let kept = Hashed::new(message, &message.body);
    let restored = restored.as_deref().map(|body| Hashed::new(message, body));
    let hashed = match restored {
        Some(restored) if fits(&kept, &restored) => restored,
        _ => kept,
    };
    let route = route::find(message, &options.given);
    let arrived = route.border.arrived;
    let case = Case {
        hashed,
        author: Author::of(message),
        route,
        at: arrived.unwrap_or(options.now),
        reveal: options.reveal,
    };
    let judged = judge(&case, dns);
    let verdict = judged.verdict();
    let advice = advise(&case, &judged, verdict, dns);
    let reverse = case
        .route
        .border
        .client
        .filter(|&client| name::is_public(client))
        .map(|client| reverse(client, dns));
    let cost = judged.spf.as_ref().ok().and_then(|spf| {
        let record = spf.record.as_deref()?;
        let costly = matches!(
            spf.problem,
            Some(Problem::TooManyLookups | Problem::TooManyVoids)
        );
        costly.then(|| spf::cost(&spf.domain, record, dns))
    });
    let mut report = Report {
        author: case.author,
        envelope: case.route.envelope.map(|envelope| match envelope {
            Envelope::Address(address) => address.domain,
            Envelope::Empty => String::new(),
        }),
        border: case.route.border,
        claims: case.route.claims,
        not_believed: case.route.not_believed,
        judged,
        reverse,
        verdict,
        advice,
        cost,
        earlier: case.route.earlier.first().copied(),
        notes: Vec::new(),
    };
    report.notes = notes(message, &report, options, dns);
    report
}

/// Whether the body as it was before the mailbox is the better one: unless a signature says that
/// the lines had their `>` all along.
fn fits(kept: &Hashed<'_>, restored: &Hashed<'_>) -> bool {
    let matches = |hashed: &Hashed<'_>| {
        dkim::signatures(hashed.message)
            .filter_map(|(_, signature)| signature.ok())
            .any(|signature| hashed.matches(&signature))
    };
    matches(restored) || !matches(kept)
}

fn notes(message: &Message, report: &Report, options: &Options, dns: &dyn Dns) -> Vec<Note> {
    let mut notes = Vec::new();
    match report.border.arrived {
        Some(arrived) => {
            let days = (options.now.as_second() - arrived.as_second()) / SECONDS_A_DAY;
            if days >= DAYS_THAT_COUNT && !options.recorded {
                notes.push(Note::Old(days));
            }
        }
        None => notes.push(Note::NoArrival),
    }
    if options.recorded {
        notes.push(Note::Recorded);
    }
    if report.border.client.is_none() {
        notes.push(Note::UncertainClient(
            report.border.candidates.clone(),
            report.border.unseen,
            report.border.began,
        ));
    }
    let signatures = message.all("DKIM-Signature").count();
    if signatures > dkim::MOST_SIGNATURES {
        notes.push(Note::MoreSignatures(signatures - dkim::MOST_SIGNATURES));
    }
    if message.all("DKIM2-Signature").next().is_some() {
        notes.push(Note::LaterSignatures);
    }
    for signature in report
        .judged
        .dkim
        .iter()
        .filter(|one| one.outcome == dkim::Outcome::Pass)
    {
        if let Some(unsigned) = signature.unsigned {
            notes.push(Note::Unsigned(signature.domain.clone(), unsigned));
        }
        if signature.testing {
            notes.push(Note::TestKey(signature.domain.clone()));
        }
    }
    if let (Some(dmarc), Author::One(author)) = (&report.judged.dmarc, &report.author) {
        notes.extend(dmarc.several.iter().cloned().map(Note::SeveralPolicies));
        if let Some(found) = dmarc.found.as_ref().filter(|found| found.policy.is_none()) {
            notes.push(Note::UnusablePolicy(found.domain.clone()));
        }
        let proven = proven(&report.judged.spf, &report.judged.dkim);
        let older = dmarc::check(author, &proven, Rules::List, dns).outcome;
        let known = |outcome| outcome != dmarc::Outcome::Unknown;
        if older != dmarc.outcome && known(older) && known(dmarc.outcome) {
            notes.push(Note::OlderRules(older));
        }
    }
    notes.extend(said_otherwise(report));
    if report.not_believed {
        notes.push(Note::NotBelieved);
    }
    if let Some((client, reverse)) = report.border.client.zip(report.reverse.as_ref()) {
        match reverse {
            Reverse::Name(_) => {}
            Reverse::OneWay(name) => notes.push(Note::HostNameOneWay(client, name.clone())),
            Reverse::None => notes.push(Note::NoHostName(client)),
            Reverse::Unknown(_) => notes.push(Note::HostNameUnknown(client)),
        }
    }
    if report.verdict == Verdict::Pass {
        notes.push(Note::NotTheWholeStory);
    }
    notes
}

fn said_otherwise(report: &Report) -> Vec<Note> {
    let Some(claims) = &report.claims else {
        return Vec::new();
    };
    let signatures = &report.judged.dkim;
    let any = |outcome| signatures.iter().any(|one| one.outcome == outcome);
    let ours = |method: &str| match method {
        "spf" => report
            .judged
            .spf
            .as_ref()
            .ok()
            .map(|spf| spf.outcome.word()),
        "dkim" if any(dkim::Outcome::Unknown) => None,
        "dkim" if any(dkim::Outcome::Pass) => Some("pass"),
        "dkim" if signatures.is_empty() => Some("none"),
        "dkim" => Some("fail"),
        "dmarc" => report
            .judged
            .dmarc
            .as_ref()
            .map(|dmarc| dmarc.outcome.word()),
        _ => None,
    };
    claims
        .results
        .iter()
        .filter_map(|(method, theirs)| {
            let ours = ours(method).filter(|ours| *ours != "unknown")?;
            let differs = (theirs == "pass") != (ours == "pass");
            differs.then(|| Note::SaidOtherwise(method, theirs.clone(), ours))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkim::tests::sign;

    /// A program that keeps mail in one file writes `>` before a line that starts with `From`.
    /// The line can also have had it from the start.
    #[test]
    fn reads_the_body_as_it_was_signed() {
        let tags = "d=a.example; s=s; c=simple/simple; h=from";
        for body in ["From here\n", ">From here\n", "From here\n>From there\n"] {
            let signed = sign(&format!("From: a@a.example\n\n{body}"), tags);
            let kept = signed.replace("\nFrom here", "\n>From here");
            let mailbox = format!("From x Mon Dec  1 10:00:05 2025\n{kept}\n");
            let message = Message::parse(mailbox.as_bytes()).unwrap();
            let restored = message.body_before_mailbox().unwrap();
            let right = body == "From here\n";
            assert_eq!(
                fits(
                    &Hashed::new(&message, &message.body),
                    &Hashed::new(&message, &restored)
                ),
                right || !body.starts_with('>'),
                "{body}"
            );
        }
    }
}
