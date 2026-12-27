use ring::digest::{SHA256, digest};

use super::key::Key;
use super::{Hashed, Signature, canonical, signed_text};
use crate::message::Field;

/// A text at the end of a mailing list is shorter than this.
const MOST_ADDED_LINES: usize = 2000;
const MOST_GUESSES: usize = 500;
const MOST_BYTES: usize = 64 << 20;

/// What was done to the signed fields. Undoing it makes the signature right again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldChange {
    /// A field with this name was put in.
    Added(String),
    /// Something was put before the subject.
    Subject,
    /// The address in `From` was replaced, and this field still has the old one.
    From(String),
    /// Only the line breaks inside of fields are different.
    Folding,
}

/// How many lines were added at the end of the body after it was signed.
pub fn added_lines(hashed: &Hashed<'_>, signature: &Signature) -> Option<usize> {
    if signature.length.is_some() {
        return None;
    }
    let (form, hash) = (signature.body_form, &signature.body_hash);
    canonical::added_lines(hashed.body, form, hash, MOST_ADDED_LINES)
}

/// Looks for the change that broke the signature by undoing one at a time.
pub fn of_fields(
    fields: &[Field],
    signature: &Signature,
    own: &Field,
    key: &Key,
) -> Option<FieldChange> {
    let mut search = Search {
        signature,
        own,
        key,
        signed: key.signed_hash(&signature.value),
        guesses: 0,
        bytes: 0,
    };
    let covered = |field: &Field| signature.fields.iter().any(|name| field.is(name));
    for (index, field) in fields
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, field)| covered(field))
    {
        let others = fields[..index].iter().chain(&fields[index + 1..]);
        if search.proves(others) {
            let name = String::from_utf8_lossy(field.name()).into_owned();
            return Some(FieldChange::Added(name));
        }
    }
    if let Some(index) = fields.iter().rposition(|field| field.is("Subject")) {
        for value in shorter(fields[index].value()) {
            if search.with(fields, index, &value) {
                return Some(FieldChange::Subject);
            }
        }
    }
    if let Some(index) = fields.iter().rposition(|field| field.is("From")) {
        for name in ["X-Original-From", "Reply-To", "X-Original-Sender"] {
            for old in fields.iter().filter(|field| field.is(name)) {
                if search.with(fields, index, old.value()) {
                    return Some(FieldChange::From(name.to_owned()));
                }
            }
        }
    }
    let unfolded: Vec<Field> = fields.iter().map(unfold).collect();
    search
        .proves(unfolded.iter())
        .then_some(FieldChange::Folding)
}

struct Search<'a> {
    signature: &'a Signature,
    own: &'a Field,
    key: &'a Key,
    signed: Option<Vec<u8>>,
    guesses: usize,
    bytes: usize,
}

impl Search<'_> {
    fn with(&mut self, fields: &[Field], index: usize, value: &[u8]) -> bool {
        let changed = fields[index].with_value(value);
        let fields = fields[..index]
            .iter()
            .chain([&changed])
            .chain(&fields[index + 1..]);
        self.proves(fields)
    }

    fn proves<'f>(&mut self, fields: impl DoubleEndedIterator<Item = &'f Field> + Clone) -> bool {
        if self.guesses == MOST_GUESSES || self.bytes > MOST_BYTES {
            return false;
        }
        let text = signed_text(fields, self.signature, self.own);
        self.guesses += 1;
        self.bytes += text.len();
        let hash = digest(&SHA256, &text);
        match &self.signed {
            Some(signed) => signed == hash.as_ref(),
            None => self
                .key
                .verifies(&text, hash.as_ref(), &self.signature.value),
        }
    }
}

/// The subject without what lists and filters put before it, such as `[name]` or `SPAM:`.
fn shorter(value: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for end in [&b"]"[..], b":", b"***", b"}", b")"] {
        let mut from = 0;
        while let Some(at) = value[from..]
            .windows(end.len())
            .position(|part| part == end)
        {
            from += at + end.len();
            let mut rest = b" ".to_vec();
            rest.extend_from_slice(value[from..].trim_ascii_start());
            found.push(rest);
            if found.len() >= 20 {
                return found;
            }
        }
    }
    found
}

fn unfold(field: &Field) -> Field {
    let mut value = Vec::with_capacity(field.value().len());
    for line in field.value().split(|&byte| byte == b'\n') {
        value.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
    }
    value.extend_from_slice(b"\r\n");
    field.with_value(&value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkim::signatures;
    use crate::dkim::tests::{key_record, sign};
    use crate::message::Message;

    #[test]
    fn stops_searching_at_the_limits() {
        let file = sign("From: a@a.example\n\n", "d=a.example; s=s; h=from");
        let message = Message::parse(file.as_bytes()).unwrap();
        let (own, signature) = signatures(&message).next().unwrap();
        let (signature, key) = (signature.unwrap(), Key::parse(&key_record()).unwrap());
        for (guesses, bytes, found) in [
            (0, 0, true),
            (MOST_GUESSES, 0, false),
            (0, MOST_BYTES + 1, false),
        ] {
            let mut search = Search {
                signature: &signature,
                own,
                key: &key,
                signed: None,
                guesses,
                bytes,
            };
            assert_eq!(search.proves(message.fields.iter()), found);
        }
    }
}
