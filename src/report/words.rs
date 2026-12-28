use super::text::proofs;
use super::{Note, Report};
use crate::advice::{Cause, Change, Condition};
use crate::arc;
use crate::dkim::change::FieldChange;
use crate::dkim::key::Unusable;
use crate::dkim::{self, Reason};
use crate::judge::{Author, Missing};
use crate::spf::{self, Cost, Problem};

impl Report {
    /// Whether a DMARC policy applies to the message.
    pub fn has_policy(&self) -> bool {
        self.judged
            .dmarc
            .as_ref()
            .and_then(|dmarc| dmarc.found.as_ref())
            .is_some_and(|found| found.policy.is_some())
    }
}

pub fn author(author: &Author) -> String {
    match author {
        Author::One(domain) => domain.clone(),
        Author::Several => "more than one domain".into(),
        Author::Unreadable => "no address that can be read with certainty".into(),
    }
}

pub fn missing_text(missing: Missing) -> &'static str {
    match missing {
        Missing::Client => "it is not certain which server handed the message over. Give --client",
        Missing::Envelope => "the message has no Return-Path. Give --sender",
        Missing::Helo => {
            "the envelope sender is empty, and the name that the client gave is not known. Give --helo"
        }
    }
}

/// What is wrong with the SPF record of `own`, or with one that it refers to.
pub fn problem_text(problem: &Problem, own: &str) -> String {
    let record = |domain: &str| {
        if domain == own {
            "the record".to_owned()
        } else {
            format!("the record of {domain}")
        }
    };
    match problem {
        Problem::SeveralRecords { domain, records } if domain == own => {
            format!(
                "there are {} SPF records, and only one is allowed",
                records.len()
            )
        }
        Problem::SeveralRecords { domain, records } => {
            format!(
                "{domain} has {} SPF records, and only one is allowed",
                records.len()
            )
        }
        Problem::Syntax { domain, term } => {
            format!("{} has a mistake in {}", record(domain), start_of(term))
        }
        Problem::TooManyLookups => {
            format!(
                "the record needs more than {} DNS lookups",
                spf::MOST_LOOKUPS
            )
        }
        Problem::TooManyVoids => "the record names more than 2 hosts that do not exist".into(),
        Problem::TooManyHosts { name } => format!("{name} has more than 10 mail servers"),
        Problem::NoRecord { domain, target } => {
            format!(
                "{} refers to {target}, which has no SPF record",
                record(domain)
            )
        }
        Problem::Private { domain } => format!(
            "{} asks for the address before the @. Allow that with --reveal-sender",
            record(domain)
        ),
        Problem::Nameless { domain } => format!(
            "{} asks what the client called itself, which the message does not show. Give --helo",
            record(domain)
        ),
        Problem::Dns { name, failure } if name == own => failure.to_string(),
        Problem::Dns { name, failure } => format!("{name}: {failure}"),
    }
}

pub fn reason_text(reason: &Reason) -> String {
    match reason {
        Reason::Malformed(tag) => format!("the signature is wrong at {}", start_of(tag)),
        Reason::Algorithm(name) => format!("{} is not accepted any more", start_of(name)),
        Reason::FromNotSigned => "the signature does not cover From".into(),
        Reason::Identity => "the signature names two different domains".into(),
        Reason::Expired(at) => at.map_or_else(
            || "the signature expired".into(),
            |at| {
                format!(
                    "the signature expired on {}",
                    at.strftime("%Y-%m-%d %H:%M UTC")
                )
            },
        ),
        Reason::BodyChanged => "the body changed after signing".into(),
        Reason::BodyMismatch => "the body does not match the signature".into(),
        Reason::BodyMissing => "the file has no body to compare".into(),
        Reason::BodyCut => "a part of the signed body is missing".into(),
        Reason::NoKey(None) => "there is no key in DNS".into(),
        Reason::NoKey(Some(alias)) => format!("DNS points to {alias}, which has no key"),
        Reason::SeveralKeys(records) => {
            format!("DNS has {} records where one key belongs", records.len())
        }
        Reason::Unusable(unusable) => unusable_text(unusable),
        Reason::Restricted(tag) => format!("the key in DNS does not allow this use ({tag}=)"),
        Reason::OtherAlgorithm => "the key in DNS is of another type than the signature".into(),
        Reason::TooShort(bits) => format!("the key has {bits} bits, and 1024 is the least"),
        Reason::TooLong(bits) => format!("the key has {bits} bits, too many to check here"),
        Reason::WrongKey => "the key in DNS is not the one that signed".into(),
        Reason::FieldsChanged => "a signed header field changed after signing".into(),
        Reason::KeyOrFields => {
            "the key in DNS is not the one that signed, or a signed header field changed".into()
        }
        Reason::Dns(failure) => format!("the key could not be looked up: {failure}"),
    }
}

fn unusable_text(unusable: &Unusable) -> String {
    match unusable {
        Unusable::Revoked => "the key was withdrawn (p= is empty)".into(),
        Unusable::NoKey => "the record in DNS has no key (p=)".into(),
        Unusable::Tags(part) => format!("the record in DNS has a mistake in {}", start_of(part)),
        Unusable::Version => "the record in DNS does not start with v=DKIM1".into(),
        Unusable::Type(name) => format!("the key in DNS has an unknown type, {}", start_of(name)),
        Unusable::Encoding => "the key in DNS is damaged".into(),
        Unusable::CutOff(there, needed) => {
            format!("the key in DNS is cut off after {there} of {needed} bytes")
        }
        Unusable::Structure => "the record in DNS holds no key of its type".into(),
    }
}

/// The start of a text of somebody else, which may be long.
fn start_of(part: &str) -> String {
    const SHOWN: usize = 60;
    match part.char_indices().nth(SHOWN) {
        Some((end, _)) => format!("{}...", &part[..end]),
        None => part.to_owned(),
    }
}

pub fn arc_problem(problem: &arc::Problem) -> String {
    match problem {
        arc::Problem::Chain => "the seals do not form a chain".into(),
        arc::Problem::AlreadyBroken(number) => {
            format!("seal {number} says that the chain was broken before it")
        }
        arc::Problem::Message(number, reason) => {
            format!("signature {number}: {}", reason_text(reason))
        }
        arc::Problem::Seal(number, reason) => format!("seal {number}: {}", reason_text(reason)),
    }
}

/// Why the message was not trusted, in one or two sentences.
pub fn cause(report: &Report) -> Vec<String> {
    let from = author(&report.author);
    match &report.advice.cause {
        Cause::NotHere => {
            let proofs = report
                .judged
                .dmarc
                .as_ref()
                .map_or_else(String::new, proofs);
            vec![format!("{from} is proven, by {proofs}.")]
        }
        Cause::NoAuthor => {
            vec!["From has no address that every program reads in the same way.".into()]
        }
        Cause::SeveralAuthors => {
            vec!["From names more than one domain, so no check can say who sent it.".into()]
        }
        Cause::Signature { index, change } => {
            signature_cause(&report.judged.dkim[*index], change.as_ref())
        }
        Cause::Sender => vec![sender_cause(report)],
        Cause::Forwarded(address) => vec![
            sender_cause(report),
            format!(
                "An earlier step names {address}, which it allows. If that step is true, {} passed",
                client(report)
            ),
            "the message on.".into(),
        ],
        Cause::Exact(others) => {
            vec![format!(
                "{} proven, and the DMARC record asks for exactly {from}.",
                are(others)
            )]
        }
        Cause::Untied(others) => vec![
            format!(
                "{} proven, and nothing in DNS ties {from} to that.",
                are(others)
            ),
            "RFC 9989 asks for a DMARC record at the domain that they share.".into(),
        ],
        Cause::OnlyOthers(others) => vec![format!("Only {} proven, and not {from}.", are(others))],
        Cause::NoProof => vec![format!(
            "Nothing proves that the message comes from {from}."
        )],
        Cause::OpenRecord => {
            let mistaken = report
                .judged
                .spf
                .as_ref()
                .is_ok_and(|spf| !report.judged.everybody && spf.problem.is_some());
            let lead = if mistaken {
                "With the mistake corrected, the SPF record lets everybody send"
            } else {
                "The SPF record lets everybody send"
            };
            vec![format!(
                "{lead}, which proves nothing about {from}. It has to change."
            )]
        }
        Cause::Unknown => vec!["Not known: a check that decides could not be made.".into()],
    }
}

fn are(names: &[String]) -> String {
    let verb = if names.len() == 1 { "is" } else { "are" };
    format!("{} {verb}", names.join(" and "))
}

fn client(report: &Report) -> String {
    report
        .border
        .client
        .map_or_else(|| "The client".into(), |client| client.to_string())
}

fn signature_cause(checked: &dkim::Checked, change: Option<&Change>) -> Vec<String> {
    let reason = checked
        .reason
        .as_ref()
        .map_or_else(String::new, reason_text);
    let mut lines = vec![format!(
        "The signature of {} fails: {reason}.",
        checked.domain
    )];
    lines.extend(change.map(|change| match change {
        Change::Lines(1) => "Without the last line of the body it is right.".into(),
        Change::Lines(count) => format!("Without the last {count} lines of the body it is right."),
        Change::Field(FieldChange::Added(name)) => {
            format!("Without one {} field it is right.", start_of(name))
        }
        Change::Field(FieldChange::Subject) => {
            "Without the text that was put before the subject it is right.".into()
        }
        Change::Field(FieldChange::From(name)) => {
            format!("With the address of {name} in From it is right.")
        }
        Change::Field(FieldChange::Folding) => {
            "With every header field on one line it is right.".into()
        }
    }));
    lines
}

fn sender_cause(report: &Report) -> String {
    let Ok(checked) = &report.judged.spf else {
        return String::new();
    };
    let domain = &checked.domain;
    match &checked.problem {
        Some(problem) => format!("SPF of {domain} fails: {}.", problem_text(problem, domain)),
        None if checked.outcome == spf::Outcome::None
            && report
                .advice
                .fix
                .as_ref()
                .is_some_and(|fix| !fix.replaces().is_empty()) =>
        {
            format!("{domain} has an SPF record that no receiver can read.")
        }
        None if checked.outcome == spf::Outcome::None => {
            format!("{domain} has no SPF record, and no signature proves the message.")
        }
        None => format!(
            "The SPF record of {domain} does not allow {}.",
            client(report)
        ),
    }
}

/// What has to be true before any advice may be followed. Every message can be forged, and advice
/// that makes a forged one pass opens the domain to its sender.
pub fn premise(report: &Report, condition: &Condition) -> Vec<String> {
    match condition {
        Condition::OwnMessage => vec![
            "Only if you, or a provider you use, sent this message. If not, it is forged".into(),
            "and has to fail.".into(),
        ],
        Condition::KnownClient(client) | Condition::FirstRecord(client) => {
            let mut lines = vec![format!(
                "Only if {client} is a server of yours or of a provider you use."
            )];
            match report.earlier {
                Some(earlier) => lines.extend([
                    "It can also be a filter or a forwarder of the receiver. Then leave the record"
                        .into(),
                    format!("as it is, and check again with --client {earlier}."),
                    "If it is neither, this message is forged and has to fail.".into(),
                ]),
                None => lines.push("If it is not, this message is forged and has to fail.".into()),
            }
            lines
        }
    }
}

/// What to do when there is no record that was proven to help.
pub fn without_record(report: &Report) -> Vec<String> {
    let from = author(&report.author);
    let alias = report.advice.alias.as_ref().map(|(name, target)| {
        vec![
            format!("{name} is an alias (CNAME) of {target}, so no TXT record can be there."),
            format!(
                "The owner of {target} has to change the record, or the alias has to go first."
            ),
        ]
    });
    let steps = match &report.advice.cause {
        Cause::NotHere => return alias.unwrap_or_default(),
        Cause::Unknown => return Vec::new(),
        Cause::OpenRecord => {
            return vec![
                "Take out what lets everybody send, and name your own servers in its place.".into(),
                "Which ones those are cannot be known from one message.".into(),
            ];
        }
        _ if alias.is_some() => alias.unwrap_or_default(),
        Cause::NoAuthor | Cause::SeveralAuthors => {
            vec!["Send with one address in From. No DNS record changes this.".into()]
        }
        Cause::Signature { index, change } => {
            signature_steps(&report.judged.dkim[*index], change.is_some())
        }
        Cause::Sender => sender_steps(report),
        Cause::Forwarded(_) => vec![
            format!("Sign with DKIM for {from}: a signature survives forwarding, SPF does not."),
            "Do not add the forwarding server to the SPF record.".into(),
        ],
        Cause::Exact(_) | Cause::Untied(_) => {
            vec![format!(
                "Send with a proven domain in From, or prove exactly {from}."
            )]
        }
        Cause::OnlyOthers(_) | Cause::NoProof => vec![
            format!("Let the server or provider that sent it sign for {from}. It gives you a"),
            "record with a selector and a key, which this message does not have.".into(),
        ],
    };
    [premise(report, &Condition::OwnMessage), steps].concat()
}

fn signature_steps(checked: &dkim::Checked, known_change: bool) -> Vec<String> {
    match &checked.reason {
        Some(
            Reason::BodyChanged | Reason::BodyMismatch | Reason::BodyCut | Reason::FieldsChanged,
        ) => {
            let who = if known_change {
                "A server or mailing list on the way changed the message."
            } else {
                "A server on the way, or the program that saved the file, can have changed it."
            };
            vec![
                who.into(),
                "No DNS record repairs that. Messages have to be passed on unchanged, or in the"
                    .into(),
                "name of the one that changes them.".into(),
            ]
        }
        Some(Reason::NoKey(_) | Reason::Unusable(_) | Reason::SeveralKeys(_)) => vec![
            format!(
                "Look up selector {} at the server or provider that signs your mail. If it knows",
                checked.selector
            ),
            format!(
                "that selector, publish the record it shows at {}.",
                checked.key_name()
            ),
            "The message does not have it.".into(),
        ],
        Some(
            Reason::WrongKey | Reason::KeyOrFields | Reason::OtherAlgorithm | Reason::TooShort(_),
        ) => vec![
            format!(
                "Do not replace the key at {}: other mail can",
                checked.key_name()
            ),
            "depend on it. Give the server that sent this a selector and a key of its own.".into(),
        ],
        _ => vec!["Set up the server that signs. No DNS record repairs this.".into()],
    }
}

fn sender_steps(report: &Report) -> Vec<String> {
    let problem = report
        .judged
        .spf
        .as_ref()
        .ok()
        .and_then(|checked| checked.problem.as_ref());
    match problem {
        Some(Problem::TooManyLookups) => {
            let mut lines = vec![
                format!(
                    "Remove what you do not use, down to {} lookups.",
                    spf::MOST_LOOKUPS
                ),
                "Which of these you still need cannot be known from one message.".into(),
            ];
            lines.extend(report.cost.iter().flat_map(cost_lines));
            lines
        }
        Some(Problem::TooManyVoids) => {
            let mut lines = vec!["Take out the hosts that do not exist.".to_owned()];
            lines.extend(report.cost.as_ref().and_then(gone_line));
            lines
        }
        Some(Problem::SeveralRecords { domain, .. }) => vec![
            format!("Make one record of those at {domain}."),
            "They cannot be put together here without a change to what they allow.".into(),
        ],
        Some(Problem::Syntax { domain, term }) => {
            vec![format!(
                "Correct {} in the SPF record at {domain}.",
                start_of(term)
            )]
        }
        Some(Problem::NoRecord { domain, target }) => {
            vec![format!(
                "Correct or remove {target} in the SPF record at {domain}."
            )]
        }
        _ => vec!["No record was found that makes this message pass.".into()],
    }
}

/// The hosts in a record that do not exist, when there are any.
pub fn gone_line(cost: &Cost) -> Option<String> {
    const SHOWN: usize = 10;
    let mut gone = cost.gone.clone();
    gone.sort_unstable();
    gone.dedup();
    let names: Vec<String> = gone.iter().take(SHOWN).map(|name| start_of(name)).collect();
    let more = match gone.len().saturating_sub(SHOWN) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    (!names.is_empty()).then(|| format!("These do not exist: {}{more}.", names.join(", ")))
}

/// The lookups of a record, term by term.
pub fn cost_lines(cost: &Cost) -> Vec<String> {
    const SHOWN: usize = 30;
    let total = format!("{:>3}  lookups in all", cost.lookups);
    let mut lines = vec![total];
    let terms = cost.terms.iter().take(SHOWN);
    lines.extend(terms.map(|(term, lookups)| format!("{lookups:>3}  {}", start_of(term))));
    if cost.terms.len() > SHOWN {
        lines.push(format!("     and {} terms more", cost.terms.len() - SHOWN));
    }
    lines
}

pub fn note_text(note: &Note) -> String {
    match note {
        Note::Old(days) => format!(
            "The message arrived {days} days ago, and DNS was asked now. It may have changed since."
        ),
        Note::NoArrival => {
            "The message does not show when it arrived. It was checked as if that was now.".into()
        }
        Note::UncertainClient(candidates, unseen, began) => {
            let which = match candidates.as_slice() {
                [] => "No field that is certain names an address.".to_owned(),
                [one] => format!("It can be {one}, only if your receiver wrote the line with it."),
                more => {
                    const SHOWN: usize = 4;
                    let shown: Vec<String> = more.iter().take(SHOWN).map(ToString::to_string).collect();
                    format!(
                        "A stranger can have written each of these: {}{}. Use one only if your receiver wrote the line with it.",
                        shown.join(", "),
                        if more.len() > SHOWN { " and more below" } else { "" }
                    )
                }
            };
            let log = if *unseen {
                " The right address may not be in the message at all. Then it stands in the log of the mail server."
            } else {
                ""
            };
            let local = if *began {
                " The message began on a machine of the receiver, or a program there handed it back. When it came in from outside before that, find the line that your own server wrote then, and give its address with --client. A user or program on that machine can have written such a line too: compare it with the log."
            } else {
                ""
            };
            format!("Which server handed the message over is not certain. {which}{log}{local}")
        }
        Note::Recorded => "The DNS answers come from a file. DNS itself was not asked.".into(),
        Note::NotTheWholeStory => {
            "Mail that passes can still be seen as spam, for its content or the reputation of its server.".into()
        }
        Note::MoreSignatures(count) => format!("{count} more DKIM signatures were not checked."),
        Note::LaterSignatures => "It also has DKIM2 signatures, which were not checked.".into(),
        Note::SaidOtherwise(method, theirs, ours) => format!(
            "The receiver found {method}={theirs}, and this check {ours}: DNS or the file changed since."
        ),
        Note::OlderRules(outcome) => format!(
            "Receivers that still follow RFC 7489, which RFC 9989 replaced, get DMARC {}.",
            outcome.word()
        ),
        Note::Unsigned(domain, 0) => format!(
            "The signature of {domain} names a length (l=), so text can be added below it. Some receivers refuse that."
        ),
        Note::Unsigned(domain, bytes) => {
            format!("The signature of {domain} names a length (l=) and leaves {bytes} bytes open. Some receivers refuse that.")
        }
        Note::TestKey(domain) => {
            format!("The key of {domain} is marked as a test (t=y), so some receivers ignore it.")
        }
        Note::NoHostName(client) => {
            format!("{client} has no host name in DNS, and Gmail and others ask for one.")
        }
        Note::HostNameOneWay(client, name) => {
            format!("{client} is called {name}, which does not lead back to it. Gmail and others ask for that.")
        }
        Note::HostNameUnknown(client) => format!("The host name of {client} could not be looked up."),
        Note::NotBelieved => {
            "Authentication-Results of other servers were not used, because anybody can write them.".into()
        }
        Note::SeveralPolicies(domain) => {
            format!("{domain} has several DMARC records, which count as none. Keep one.")
        }
        Note::UnusablePolicy(domain) => {
            format!("The DMARC record of {domain} has no policy (p=) that can be used.")
        }
    }
}

#[cfg(test)]
mod tests;
