use std::cell::RefCell;
use std::collections::BTreeMap;

use jiff::Timestamp;
use ring::digest::{SHA256, digest};

use crate::dns::{Answer, Dns, Failure, Kind, Value};
use crate::message::{Field, Message};
use crate::name;
use crate::tags::Tags;

pub mod canonical;
pub mod change;
pub mod key;

use canonical::Form;
use key::{Algorithm, Key, Unusable};

/// More signatures than this are named and not checked.
pub const MOST_SIGNATURES: usize = 20;
const MOST_SIGNED_FIELDS: usize = 1000;

/// What a signature says about itself. A seal of ARC has the same parts.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Signature {
    pub domain: String,
    pub selector: String,
    pub algorithm: Algorithm,
    pub header_form: Form,
    pub body_form: Form,
    pub fields: Vec<String>,
    pub body_hash: Vec<u8>,
    /// The signature proper, `b=`.
    pub value: Vec<u8>,
    pub length: Option<u64>,
    pub expires: Option<i64>,
    /// The domain of `i=`, when it is there.
    pub identity: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The field cannot be read. Holds the tag that is wrong or missing.
    Malformed(String),
    Algorithm(String),
    FromNotSigned,
    Identity,
    Expired(Option<Timestamp>),
    /// The key signed another body than this one.
    BodyChanged,
    /// The body is not the one in the signature, and nothing tells that the domain signed it.
    BodyMismatch,
    /// The file has no body, so what was signed is not there to compare.
    BodyMissing,
    /// The length that was signed is more than what is there.
    BodyCut,
    /// Holds the name that DNS points to instead, when there is one.
    NoKey(Option<String>),
    SeveralKeys(Vec<String>),
    Unusable(Unusable),
    /// The key says that it is not for this.
    Restricted(&'static str),
    OtherAlgorithm,
    TooShort(usize),
    /// Longer than what can be checked here.
    TooLong(usize),
    WrongKey,
    FieldsChanged,
    /// Either of the two above: this kind of signature does not tell.
    KeyOrFields,
    Dns(Failure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    Unknown,
}

impl Outcome {
    pub fn word(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub outcome: Outcome,
    /// Empty when the field could not be read far enough.
    pub domain: String,
    pub selector: String,
    pub reason: Option<Reason>,
    pub bits: Option<usize>,
    /// The key is marked as a test, which tells receivers not to count on it.
    pub testing: bool,
    /// How many bytes at the end of the body are not signed, when the signature names a length.
    pub unsigned: Option<u64>,
    /// The key that was published.
    pub record: Option<String>,
}

impl Checked {
    /// The name at which the key is published.
    pub fn key_name(&self) -> String {
        key_name(&self.selector, &self.domain)
    }
}

pub fn key_name(selector: &str, domain: &str) -> String {
    format!("{selector}._domainkey.{domain}")
}

/// Which kind of field a signature comes from. They differ in the tags they need.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Dkim,
    /// `ARC-Message-Signature`, which is a DKIM signature without a version.
    ArcMessage,
}

/// The tags of a signature, read one at a time. A tag that is wrong gives its name.
struct Reader<'a>(&'a Tags);

impl Reader<'_> {
    fn domain(&self, tag: &str) -> Result<String, Reason> {
        self.0
            .get(tag)
            .and_then(name::domain)
            .ok_or_else(|| malformed(tag))
    }

    fn bytes(&self, tag: &str) -> Result<Vec<u8>, Reason> {
        self.0
            .packed(tag)
            .filter(|value| !value.is_empty())
            .and_then(|value| key::decode(&value))
            .ok_or_else(|| malformed(tag))
    }

    fn number(&self, tag: &str) -> Result<Option<u64>, Reason> {
        match self.0.get(tag) {
            None => Ok(None),
            Some(value) if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) => {
                Ok(Some(value.parse().unwrap_or(u64::MAX)))
            }
            Some(_) => Err(malformed(tag)),
        }
    }

    fn time(&self, tag: &str) -> Result<Option<i64>, Reason> {
        let time = self.number(tag)?;
        Ok(time.map(|time| i64::try_from(time).unwrap_or(i64::MAX)))
    }

    fn algorithm(&self) -> Result<Algorithm, Reason> {
        let name = self.0.get("a").ok_or_else(|| malformed("a"))?;
        match name.to_ascii_lowercase().as_str() {
            "rsa-sha256" => Ok(Algorithm::Rsa),
            "ed25519-sha256" => Ok(Algorithm::Edwards),
            _ => Err(Reason::Algorithm(name.to_owned())),
        }
    }

    fn forms(&self) -> Result<(Form, Form), Reason> {
        let form = |text: &str| match text {
            "simple" => Ok(Form::Simple),
            "relaxed" => Ok(Form::Relaxed),
            _ => Err(malformed("c")),
        };
        let Some(both) = self.0.packed("c") else {
            return Ok((Form::Simple, Form::Simple));
        };
        let both = both.to_ascii_lowercase();
        let (header, body) = both.split_once('/').unwrap_or((&both, "simple"));
        Ok((form(header)?, form(body)?))
    }

    fn fields(&self) -> Result<Vec<String>, Reason> {
        let list = self.0.packed("h").ok_or_else(|| malformed("h"))?;
        let fields: Vec<String> = list.split(':').map(ToOwned::to_owned).collect();
        if fields.len() > MOST_SIGNED_FIELDS || fields.iter().any(String::is_empty) {
            return Err(malformed("h"));
        }
        if !fields.iter().any(|name| name.eq_ignore_ascii_case("from")) {
            return Err(Reason::FromNotSigned);
        }
        Ok(fields)
    }

    fn identity(&self, domain: &str) -> Result<Option<String>, Reason> {
        let Some(identity) = self.0.get("i") else {
            return Ok(None);
        };
        let (_, identity) = identity.rsplit_once('@').ok_or_else(|| malformed("i"))?;
        let identity = name::domain(identity).ok_or_else(|| malformed("i"))?;
        if name::is_within(&identity, domain) {
            Ok(Some(identity))
        } else {
            Err(Reason::Identity)
        }
    }
}

fn malformed(tag: &str) -> Reason {
    Reason::Malformed(tag.to_owned())
}

impl Signature {
    /// Reads the value of the field of a signature, or says why nobody accepts it.
    pub fn parse(value: &str, source: Source) -> Result<Self, Reason> {
        let tags = Tags::parse(value).map_err(Reason::Malformed)?;
        let reader = Reader(&tags);
        if source == Source::Dkim && tags.get("v") != Some("1") {
            return Err(malformed("v"));
        }
        let domain = reader.domain("d")?;
        let (header_form, body_form) = reader.forms()?;
        let methods = tags.packed("q");
        if methods.is_some_and(|list| !list.split(':').any(|method| method == "dns/txt")) {
            return Err(malformed("q"));
        }
        let expires = reader.time("x")?;
        if reader
            .time("t")?
            .zip(expires)
            .is_some_and(|(made, expires)| expires <= made)
        {
            return Err(malformed("x"));
        }
        Ok(Self {
            selector: reader.domain("s")?,
            algorithm: reader.algorithm()?,
            header_form,
            body_form,
            fields: reader.fields()?,
            body_hash: reader.bytes("bh")?,
            value: reader.bytes("b")?,
            length: reader.number("l")?,
            expires,
            identity: match source {
                Source::Dkim => reader.identity(&domain)?,
                // In ARC this is the number of the set.
                Source::ArcMessage => None,
            },
            domain,
        })
    }
}

/// The result for a signature that cannot be read, with as much of its names as there is.
fn unread(value: &str, reason: Reason) -> Checked {
    let tags = Tags::parse(value).ok();
    let named = |tag| {
        tags.as_ref()
            .and_then(|tags| tags.get(tag))
            .and_then(name::domain)
    };
    Checked {
        domain: named("d").unwrap_or_default(),
        selector: named("s").unwrap_or_default(),
        ..failed(reason)
    }
}

fn failed(reason: Reason) -> Checked {
    Checked {
        outcome: Outcome::Fail,
        domain: String::new(),
        selector: String::new(),
        reason: Some(reason),
        bits: None,
        testing: false,
        unsigned: None,
        record: None,
    }
}

type BodyKey = (Form, Option<u64>);

/// A message with the hashes of its body, which are made once.
pub struct Hashed<'a> {
    pub message: &'a Message,
    pub body: &'a [u8],
    hashes: RefCell<BTreeMap<BodyKey, (Vec<u8>, u64)>>,
    limits: Vec<Option<u64>>,
}

impl<'a> Hashed<'a> {
    pub fn new(message: &'a Message, body: &'a [u8]) -> Self {
        let mut limits: Vec<Option<u64>> = signatures(message)
            .filter_map(|(_, signature)| Some(signature.ok()?.length))
            .collect();
        limits.sort_unstable();
        limits.dedup();
        Self {
            message,
            body,
            hashes: RefCell::default(),
            limits,
        }
    }

    /// The hash of the body and its length. The first question for a form reads the body once for
    /// all signatures.
    fn body(&self, form: Form, limit: Option<u64>) -> (Vec<u8>, u64) {
        if let Some(found) = self.hashes.borrow().get(&(form, limit)) {
            return found.clone();
        }
        let mut limits = self.limits.clone();
        if !limits.contains(&limit) {
            limits.push(limit);
        }
        let (hashes, length) = canonical::body(self.body, form, &limits);
        let mut known = self.hashes.borrow_mut();
        for (limit, hash) in limits.into_iter().zip(hashes) {
            known.insert((form, limit), (hash.as_ref().to_vec(), length));
        }
        known[&(form, limit)].clone()
    }

    /// Whether the body is the one that a signature was made for.
    pub fn matches(&self, signature: &Signature) -> bool {
        self.body(signature.body_form, signature.length).0 == signature.body_hash
    }
}

/// Checks every DKIM signature of a message (RFC 6376, 8301 and 8463).
pub fn check(hashed: &Hashed<'_>, at: Timestamp, dns: &dyn Dns) -> Vec<Checked> {
    signatures(hashed.message)
        .map(|(field, signature)| match signature {
            Ok(signature) => {
                let text = signed_text(hashed.message.fields.iter(), &signature, field);
                verify(hashed, &signature, &text, at, dns)
            }
            Err(reason) => unread(&field.text(), reason),
        })
        .collect()
}

/// The signatures that are checked, each with the field it comes from.
pub fn signatures(message: &Message) -> impl Iterator<Item = (&Field, Result<Signature, Reason>)> {
    message
        .all("DKIM-Signature")
        .take(MOST_SIGNATURES)
        .map(|field| (field, Signature::parse(&field.text(), Source::Dkim)))
}

/// Checks one signature over a text that was made with `signed_text`.
pub fn verify(
    hashed: &Hashed<'_>,
    signature: &Signature,
    text: &[u8],
    at: Timestamp,
    dns: &dyn Dns,
) -> Checked {
    let (hash, length) = hashed.body(signature.body_form, signature.length);
    let mut checked = Checked {
        outcome: Outcome::Pass,
        domain: signature.domain.clone(),
        selector: signature.selector.clone(),
        reason: None,
        bits: None,
        testing: false,
        unsigned: signature.length.map(|signed| length.saturating_sub(signed)),
        record: None,
    };
    let reason = if signature
        .expires
        .is_some_and(|expires| expires < at.as_second())
    {
        let expired = signature
            .expires
            .and_then(|expires| Timestamp::from_second(expires).ok());
        Some(Reason::Expired(expired))
    } else if hash != signature.body_hash && is_bodiless(hashed.message) {
        Some(Reason::BodyMissing)
    } else if signature.length.is_some_and(|signed| signed > length) {
        Some(Reason::BodyCut)
    } else if hash != signature.body_hash {
        Some(Reason::BodyMismatch)
    } else {
        None
    };
    let reason = if matches!(reason, None | Some(Reason::BodyMismatch)) {
        let (key_reason, published) = judge_key(signature, text, dns);
        if let Some(Published { record, key }) = published {
            checked.record = Some(record);
            checked.bits = key.as_ref().and_then(Key::bits);
            checked.testing = key.is_some_and(|key| key.testing);
        }
        match (reason, key_reason) {
            // The rest of the signature is right, so the domain did sign, with another body.
            (Some(_), None) => Some(Reason::BodyChanged),
            (Some(reason), Some(_)) => Some(reason),
            (None, key_reason) => key_reason,
        }
    } else {
        reason
    };
    checked.outcome = match &reason {
        None => Outcome::Pass,
        Some(Reason::BodyMissing | Reason::TooLong(_) | Reason::Dns(_)) => Outcome::Unknown,
        Some(_) => Outcome::Fail,
    };
    checked.reason = reason;
    checked
}

fn is_bodiless(message: &Message) -> bool {
    message.only_fields || message.body.trim_ascii().is_empty()
}

/// The TXT records at a name, as text.
pub fn published(name: &str, dns: &dyn Dns) -> Result<Vec<String>, Failure> {
    let texts = dns.texts(name)?;
    Ok(texts
        .iter()
        .map(|text| String::from_utf8_lossy(text).into_owned())
        .collect())
}

/// Why the published key does not prove a signature, or nothing when it does, and the record.
pub fn judge_key(
    signature: &Signature,
    text: &[u8],
    dns: &dyn Dns,
) -> (Option<Reason>, Option<Published>) {
    let mut records = match published(&key_name(&signature.selector, &signature.domain), dns) {
        Ok(records) => records,
        Err(failure) => return (Some(Reason::Dns(failure)), None),
    };
    if records.len() > 1 {
        return (Some(Reason::SeveralKeys(records)), None);
    }
    let Some(record) = records.pop() else {
        let name = key_name(&signature.selector, &signature.domain);
        return (Some(Reason::NoKey(alias(&name, dns))), None);
    };
    match Key::parse(&record) {
        Ok(key) => (
            fits(&key, signature, text),
            Some(Published {
                record,
                key: Some(key),
            }),
        ),
        Err(unusable) => (
            Some(Reason::Unusable(unusable)),
            Some(Published { record, key: None }),
        ),
    }
}

/// A key record, and the key in it when it can be read.
pub struct Published {
    pub record: String,
    pub key: Option<Key>,
}

/// Why a key does not prove a signature, or nothing when it does.
pub fn fits(key: &Key, signature: &Signature, text: &[u8]) -> Option<Reason> {
    if key.algorithm() != signature.algorithm {
        return Some(Reason::OtherAlgorithm);
    }
    if key
        .hashes
        .as_ref()
        .is_some_and(|hashes| !hashes.iter().any(|hash| hash == "sha256"))
    {
        return Some(Reason::Restricted("h"));
    }
    if key.other_service {
        return Some(Reason::Restricted("s"));
    }
    if key.exact
        && signature
            .identity
            .as_ref()
            .is_some_and(|name| *name != signature.domain)
    {
        return Some(Reason::Restricted("t"));
    }
    match key.bits() {
        Some(bits) if key.is_too_short() => return Some(Reason::TooShort(bits)),
        Some(bits) if key.is_too_long() => return Some(Reason::TooLong(bits)),
        _ => {}
    }
    let hash = digest(&SHA256, text);
    if key.verifies(text, hash.as_ref(), &signature.value) {
        None
    } else if key.algorithm() == Algorithm::Edwards {
        Some(Reason::KeyOrFields)
    } else if key.signed_hash(&signature.value).is_some() {
        Some(Reason::FieldsChanged)
    } else {
        Some(Reason::WrongKey)
    }
}

/// The fields that a signature covers, followed by the field of the signature itself.
pub fn signed_text<'a>(
    fields: impl DoubleEndedIterator<Item = &'a Field> + Clone,
    signature: &Signature,
    own: &Field,
) -> Vec<u8> {
    let mut below: BTreeMap<String, Vec<&Field>> = BTreeMap::new();
    for name in &signature.fields {
        below.entry(name.to_ascii_lowercase()).or_default();
    }
    for field in fields {
        let name = String::from_utf8_lossy(field.name()).to_ascii_lowercase();
        if let Some(found) = below.get_mut(&name) {
            found.push(field);
        }
    }
    let mut text = Vec::new();
    for name in &signature.fields {
        let next = below.get_mut(&name.to_ascii_lowercase()).and_then(Vec::pop);
        if let Some(field) = next {
            canonical::field(field, signature.header_form, &mut text);
        }
    }
    own_text(own, signature.header_form, &mut text);
    text
}

/// Adds the field of a signature without the signature in it and without the last line end.
pub fn own_text(own: &Field, form: Form, text: &mut Vec<u8>) {
    canonical::field(&own.with_value(&without_signature(own.value())), form, text);
    text.truncate(text.len() - 2);
}

/// Takes the value of `b=` out and leaves every other byte.
fn without_signature(value: &[u8]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(value.len());
    for (index, part) in value.split(|&byte| byte == b';').enumerate() {
        if index > 0 {
            kept.push(b';');
        }
        let equals = part.iter().position(|&byte| byte == b'=');
        match equals {
            Some(equals) if part[..equals].trim_ascii() == b"b" => {
                kept.extend_from_slice(&part[..=equals]);
            }
            _ => kept.extend_from_slice(part),
        }
    }
    if !kept.ends_with(b"\r\n") {
        kept.extend_from_slice(b"\r\n");
    }
    kept
}

/// Where the name of a key points to, when it is an alias.
fn alias(name: &str, dns: &dyn Dns) -> Option<String> {
    match dns.ask(name, Kind::Alias) {
        Answer::Found(values) => values.into_iter().find_map(|value| match value {
            Value::Name(name) if !name.is_empty() => Some(name),
            _ => None,
        }),
        _ => None,
    }
}

#[cfg(test)]
pub mod tests;
