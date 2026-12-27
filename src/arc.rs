use jiff::Timestamp;

use crate::claims::Claims;
use crate::dkim::canonical::{Form, field};
use crate::dkim::key::{self, Algorithm};
use crate::dkim::{self, Hashed, Reason, Signature, Source, own_text, signed_text, verify};
use crate::dns::Dns;
use crate::message::Field;
use crate::name;
use crate::tags::Tags;

/// The highest number a set may have (RFC 8617, 4.2.1).
const MOST_SETS: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    None,
    Pass,
    Fail,
    Unknown,
}

impl Outcome {
    pub fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The fields do not form a chain: a number is missing, double or out of order.
    Chain,
    /// A server on the way already found the chain broken.
    AlreadyBroken(usize),
    Message(usize, Reason),
    Seal(usize, Reason),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub outcome: Outcome,
    pub problem: Option<Problem>,
    /// The domains that sealed the message, the first one first.
    pub sealers: Vec<String>,
    /// What the first of them found when the message came in there.
    pub first: Vec<(&'static str, String)>,
}

#[derive(Default)]
struct Set<'a> {
    results: Option<&'a Field>,
    message: Option<&'a Field>,
    seal: Option<&'a Field>,
}

struct Seal {
    signature: Signature,
    chain: String,
}

/// Checks the chain of seals that forwarding servers put on a message (RFC 8617).
pub fn check(hashed: &Hashed<'_>, at: Timestamp, dns: &dyn Dns) -> Checked {
    let mut checked = Checked {
        outcome: Outcome::None,
        problem: None,
        sealers: Vec::new(),
        first: Vec::new(),
    };
    let sets = match collect(&hashed.message.fields) {
        Ok(sets) if sets.is_empty() => return checked,
        Ok(sets) => sets,
        Err(problem) => return ended(checked, problem),
    };
    let mut seals = Vec::new();
    for (index, (_, _, seal)) in sets.iter().enumerate() {
        match read_seal(seal) {
            Ok(seal) => {
                checked.sealers.push(seal.signature.domain.clone());
                seals.push(seal);
            }
            Err(tag) => {
                return ended(checked, Problem::Seal(index + 1, Reason::Malformed(tag)));
            }
        }
    }
    checked.first = Claims::parse(&without_number(sets[0].0)).results;
    for (index, seal) in seals.iter().enumerate() {
        let right = if index == 0 { "none" } else { "pass" };
        if seal.chain == "fail" {
            return ended(checked, Problem::AlreadyBroken(index + 1));
        }
        if seal.chain != right {
            return ended(checked, Problem::Chain);
        }
    }
    let newest = sets.len();
    if let Some(reason) = message_reason(hashed, sets[newest - 1].1, at, dns) {
        return ended(checked, Problem::Message(newest, reason));
    }
    for index in (0..newest).rev() {
        if let Some(reason) = seal_reason(&sets, index, &seals[index].signature, dns) {
            return ended(checked, Problem::Seal(index + 1, reason));
        }
    }
    checked.outcome = Outcome::Pass;
    checked
}

fn ended(mut checked: Checked, problem: Problem) -> Checked {
    checked.outcome = match &problem {
        Problem::Message(_, reason) | Problem::Seal(_, reason) => match reason {
            Reason::Dns(_) | Reason::BodyMissing | Reason::TooLong(_) => Outcome::Unknown,
            _ => Outcome::Fail,
        },
        Problem::Chain | Problem::AlreadyBroken(_) => Outcome::Fail,
    };
    checked.problem = Some(problem);
    checked
}

type Complete<'a> = (&'a Field, &'a Field, &'a Field);

/// Puts the fields together by their number. Every number up to the highest is there once.
fn collect(fields: &[Field]) -> Result<Vec<Complete<'_>>, Problem> {
    let mut sets: Vec<Set<'_>> = Vec::new();
    for field in fields {
        let kinds = [
            "ARC-Authentication-Results",
            "ARC-Message-Signature",
            "ARC-Seal",
        ];
        let Some(kind) = kinds.iter().position(|kind| field.is(kind)) else {
            continue;
        };
        let number = number(field, kind == 0)
            .filter(|number| (1..=MOST_SETS).contains(number))
            .ok_or(Problem::Chain)?;
        if sets.len() < number {
            sets.resize_with(number, Set::default);
        }
        let set = &mut sets[number - 1];
        let place = match kind {
            0 => &mut set.results,
            1 => &mut set.message,
            _ => &mut set.seal,
        };
        if place.replace(field).is_some() {
            return Err(Problem::Chain);
        }
    }
    sets.into_iter()
        .map(|set| Some((set.results?, set.message?, set.seal?)))
        .collect::<Option<_>>()
        .ok_or(Problem::Chain)
}

fn number(field: &Field, results: bool) -> Option<usize> {
    let text = field.text();
    let number = if results {
        let (name, value) = text.split(';').next()?.split_once('=')?;
        (name.trim() == "i").then(|| value.trim().to_owned())?
    } else {
        Tags::parse(&text).ok()?.get("i")?.to_owned()
    };
    number
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| number.parse().ok())?
}

/// The results without the number in front, so that they read as those of any other server.
fn without_number(field: &Field) -> Field {
    let value = field.value();
    let end = value
        .iter()
        .position(|&byte| byte == b';')
        .map_or(0, |at| at + 1);
    field.with_value(&value[end..])
}

/// Reads a seal, or returns the tag that is wrong.
fn read_seal(field: &Field) -> Result<Seal, String> {
    let tags = Tags::parse(&field.text())?;
    let need = |tag: &str| tags.packed(tag).ok_or_else(|| tag.to_owned());
    if tags.get("h").is_some() {
        return Err("h".into());
    }
    let algorithm = match need("a")?.to_ascii_lowercase().as_str() {
        "rsa-sha256" => Algorithm::Rsa,
        "ed25519-sha256" => Algorithm::Edwards,
        _ => return Err("a".into()),
    };
    let named = |tag: &str| name::domain(&need(tag)?).ok_or_else(|| tag.to_owned());
    Ok(Seal {
        signature: Signature {
            domain: named("d")?,
            selector: named("s")?,
            algorithm,
            header_form: Form::Relaxed,
            body_form: Form::Relaxed,
            fields: Vec::new(),
            body_hash: Vec::new(),
            value: key::decode(&need("b")?).ok_or("b")?,
            length: None,
            expires: None,
            identity: None,
        },
        chain: need("cv")?.to_ascii_lowercase(),
    })
}

/// Why the newest signature over the message is not right, or nothing when it is.
fn message_reason(
    hashed: &Hashed<'_>,
    own: &Field,
    at: Timestamp,
    dns: &dyn Dns,
) -> Option<Reason> {
    let signature = match Signature::parse(&own.text(), Source::ArcMessage) {
        Ok(signature) => signature,
        Err(reason) => return Some(reason),
    };
    if signature
        .fields
        .iter()
        .any(|name| name.eq_ignore_ascii_case("arc-seal"))
    {
        return Some(Reason::Malformed("h".into()));
    }
    let text = signed_text(hashed.message.fields.iter(), &signature, own);
    verify(hashed, &signature, &text, at, dns).reason
}

/// A seal covers all sets up to its own.
fn seal_reason(
    sets: &[Complete<'_>],
    index: usize,
    signature: &Signature,
    dns: &dyn Dns,
) -> Option<Reason> {
    let mut text = Vec::new();
    for (number, (results, message, seal)) in sets[..=index].iter().enumerate() {
        field(results, Form::Relaxed, &mut text);
        field(message, Form::Relaxed, &mut text);
        if number == index {
            own_text(seal, Form::Relaxed, &mut text);
        } else {
            field(seal, Form::Relaxed, &mut text);
        }
    }
    dkim::judge_key(signature, &text, dns).0
}

#[cfg(test)]
mod tests;
