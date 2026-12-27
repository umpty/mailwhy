use std::borrow::Cow;

use thiserror::Error;

pub const LARGEST_MESSAGE: usize = 64 << 20;
const LARGEST_HEAD: usize = 1 << 20;
const MOST_HEADERS: usize = 2000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NotAMessage {
    #[error("the file is empty")]
    Empty,
    #[error("the file is larger than 64 MiB")]
    TooLarge,
    #[error("the head of the message is larger than 1 MiB or has more than 2000 fields")]
    HeadTooLarge,
    #[error(
        "this is an Outlook .msg file, which does not hold the message as it was received. Save the original as .eml"
    )]
    Outlook,
    #[error("the file is UTF-16 text, so a program converted it. Save the original as .eml")]
    Converted,
    #[error("the file holds several messages. Save one of them")]
    Several,
    #[error("the file does not start with the fields of a message, such as Received or From")]
    NoFields,
}

/// One field of the head, with the bytes as they were received.
#[derive(Clone, PartialEq, Eq)]
pub struct Field {
    raw: Vec<u8>,
    colon: usize,
}

impl Field {
    fn new(raw: Vec<u8>) -> Option<Self> {
        let colon = raw.iter().position(|&byte| byte == b':')?;
        let name = raw[..colon].trim_ascii_end();
        let plain = !name.is_empty() && name.iter().all(u8::is_ascii_graphic);
        plain.then_some(Self { raw, colon })
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The name as it was written, without space before the colon.
    pub fn name(&self) -> &[u8] {
        self.raw[..self.colon].trim_ascii_end()
    }

    pub fn is(&self, name: &str) -> bool {
        self.name().eq_ignore_ascii_case(name.as_bytes())
    }

    /// Everything after the colon, with its line breaks.
    pub fn value(&self) -> &[u8] {
        &self.raw[self.colon + 1..]
    }

    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.value())
    }

    /// The same field with another value.
    #[must_use]
    pub fn with_value(&self, value: &[u8]) -> Self {
        let mut raw = self.raw[..=self.colon].to_vec();
        raw.extend_from_slice(value);
        Self {
            raw,
            colon: self.colon,
        }
    }
}

/// How the file held the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    Plain,
    Mailbox,
    AppleMail,
}

pub struct Message {
    pub fields: Vec<Field>,
    /// With the line endings of the wire, CR LF.
    pub body: Vec<u8>,
    /// Nothing follows the fields, not even the empty line that ends them.
    pub only_fields: bool,
    pub holder: Holder,
}

impl Message {
    /// Takes a file apart into the fields and the body of the message it holds.
    pub fn parse(file: &[u8]) -> Result<Self, NotAMessage> {
        if file.len() > LARGEST_MESSAGE {
            return Err(NotAMessage::TooLarge);
        }
        if file.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
            return Err(NotAMessage::Outlook);
        }
        if file.starts_with(b"\xff\xfe") || file.starts_with(b"\xfe\xff") {
            return Err(NotAMessage::Converted);
        }
        let file = file.strip_prefix(b"\xef\xbb\xbf").unwrap_or(file);
        if file.trim_ascii().is_empty() {
            return Err(NotAMessage::Empty);
        }
        let (holder, bytes) = unwrap(file)?;
        let wire = with_wire_endings(bytes);
        let (fields, body) = split(&wire)?;
        let mut body = body.map(<[u8]>::to_vec);
        if holder == Holder::Mailbox
            && let Some(body) = &mut body
        {
            // Every message in a mailbox is followed by an empty line that is not part of it.
            if body.ends_with(b"\r\n\r\n") {
                body.truncate(body.len() - 2);
            }
        }
        Ok(Self {
            fields,
            only_fields: body.is_none(),
            body: body.unwrap_or_default(),
            holder,
        })
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Field> {
        self.fields.iter().filter(move |field| field.is(name))
    }

    /// The body without the `>` that a mailbox puts before lines that start with `From`.
    pub fn body_before_mailbox(&self) -> Option<Vec<u8>> {
        if self.holder != Holder::Mailbox {
            return None;
        }
        let mut changed = false;
        let mut body = Vec::with_capacity(self.body.len());
        for line in self.body.split_inclusive(|&byte| byte == b'\n') {
            let start = line.iter().take_while(|&&byte| byte == b'>').count();
            if start > 0 && line[start..].starts_with(b"From ") {
                changed = true;
                body.extend_from_slice(&line[1..]);
            } else {
                body.extend_from_slice(line);
            }
        }
        changed.then_some(body)
    }
}

fn unwrap(file: &[u8]) -> Result<(Holder, &[u8]), NotAMessage> {
    let end = file
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap_or(file.len());
    let (first, rest) = (&file[..end], file.get(end + 1..).unwrap_or_default());
    if first.starts_with(b"From ") {
        let mut empty = false;
        for line in rest.split(|&byte| byte == b'\n') {
            if empty && line.starts_with(b"From ") {
                return Err(NotAMessage::Several);
            }
            empty = line.trim_ascii().is_empty();
        }
        return Ok((Holder::Mailbox, rest));
    }
    let digits = first.trim_ascii();
    if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
        let length = std::str::from_utf8(digits)
            .ok()
            .and_then(|digits| digits.parse::<usize>().ok());
        if let Some(message) = length.and_then(|length| rest.get(..length)) {
            return Ok((Holder::AppleMail, message));
        }
    }
    Ok((Holder::Plain, file))
}

fn with_wire_endings(bytes: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(bytes.len() + bytes.len() / 32);
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        match line.strip_suffix(b"\n") {
            Some(text) => {
                wire.extend_from_slice(text.strip_suffix(b"\r").unwrap_or(text));
                wire.extend_from_slice(b"\r\n");
            }
            None => wire.extend_from_slice(line),
        }
    }
    wire
}

fn split(wire: &[u8]) -> Result<(Vec<Field>, Option<&[u8]>), NotAMessage> {
    let mut fields: Vec<Field> = Vec::new();
    let mut raw: Vec<u8> = Vec::new();
    let mut position = 0;
    let mut body = None;
    for line in wire.split_inclusive(|&byte| byte == b'\n') {
        if matches!(line.first(), Some(b' ' | b'\t')) && !raw.is_empty() {
            raw.extend_from_slice(line);
            position += line.len();
        } else {
            if !raw.is_empty() {
                fields.push(Field::new(std::mem::take(&mut raw)).ok_or(NotAMessage::NoFields)?);
            }
            if line == b"\r\n" {
                body = Some(&wire[position + line.len()..]);
                break;
            }
            if Field::new(line.to_vec()).is_none() {
                body = Some(&wire[position..]);
                break;
            }
            raw.extend_from_slice(line);
            position += line.len();
        }
        if position > LARGEST_HEAD || fields.len() > MOST_HEADERS {
            return Err(NotAMessage::HeadTooLarge);
        }
    }
    if !raw.is_empty() {
        if !raw.ends_with(b"\r\n") {
            raw.extend_from_slice(b"\r\n");
        }
        fields.push(Field::new(raw).ok_or(NotAMessage::NoFields)?);
    }
    if !fields
        .iter()
        .any(|field| field.is("From") || field.is("Received"))
    {
        return Err(NotAMessage::NoFields);
    }
    Ok((fields, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(file: &[u8]) -> NotAMessage {
        Message::parse(file).err().unwrap()
    }

    #[test]
    fn takes_a_message_apart() {
        let message = Message::parse(b"From: a@b.example\nSubject: one\n two\n\nbody\n").unwrap();
        assert_eq!(message.fields.len(), 2);
        assert_eq!(message.fields[1].raw(), b"Subject: one\r\n two\r\n");
        assert_eq!(message.fields[1].name(), b"Subject");
        assert_eq!(message.fields[1].value(), b" one\r\n two\r\n");
        assert_eq!(message.body, b"body\r\n");
        assert!(!message.only_fields);
    }

    #[test]
    fn keeps_line_endings_that_are_right() {
        let message = Message::parse(b"From: a@b.example\r\n\r\none\r\ntwo\rthree").unwrap();
        assert_eq!(message.body, b"one\r\ntwo\rthree");
    }

    #[test]
    fn knows_a_message_without_a_body() {
        let message = Message::parse(b"From: a@b.example").unwrap();
        assert!(message.only_fields);
        assert_eq!(message.fields[0].raw(), b"From: a@b.example\r\n");
        let message = Message::parse(b"From: a@b.example\n\n").unwrap();
        assert!(!message.only_fields && message.body.is_empty());
    }

    #[test]
    fn a_line_that_is_no_field_starts_the_body() {
        let message = Message::parse(b"From: a@b.example\nno field\nX: y\n").unwrap();
        assert_eq!(message.fields.len(), 1);
        assert_eq!(message.body, b"no field\r\nX: y\r\n");
    }

    #[test]
    fn reads_a_mailbox_with_one_message() {
        let file =
            b"From a@b.example Mon Jan  1 00:00:00 2024\nFrom: a@b.example\n\n>From here\n\n";
        let message = Message::parse(file).unwrap();
        assert_eq!(message.holder, Holder::Mailbox);
        assert_eq!(message.body, b">From here\r\n");
        assert_eq!(message.body_before_mailbox().unwrap(), b"From here\r\n");
    }

    #[test]
    fn reads_a_message_of_apple_mail() {
        let message =
            Message::parse(b"24\nFrom: a@b.example\n\nbody\n<?xml version=\"1.0\"?>\n").unwrap();
        assert_eq!(message.holder, Holder::AppleMail);
        assert_eq!(message.body, b"body\r\n");
        assert_eq!(message.body_before_mailbox(), None);
    }

    #[test]
    fn refuses_what_is_no_message() {
        assert_eq!(refused(b""), NotAMessage::Empty);
        assert_eq!(refused(b" \n\n"), NotAMessage::Empty);
        assert_eq!(
            refused(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1rest"),
            NotAMessage::Outlook
        );
        assert_eq!(refused(b"\xff\xfeF\0"), NotAMessage::Converted);
        assert_eq!(refused(b"hello\nworld\n"), NotAMessage::NoFields);
        assert_eq!(refused(b"{\"a\": 1}"), NotAMessage::NoFields);
        assert_eq!(
            refused(b"From x\nFrom: a@b.example\n\nbody\n\nFrom y\nFrom: c@d.example\n\n"),
            NotAMessage::Several
        );
        assert_eq!(
            refused(&vec![b'a'; LARGEST_MESSAGE + 1]),
            NotAMessage::TooLarge
        );
        let many = "X: y\n".repeat(MOST_HEADERS + 2);
        assert_eq!(refused(many.as_bytes()), NotAMessage::HeadTooLarge);
        let long = format!("X: {}\nFrom: a@b.example\n", "y".repeat(LARGEST_HEAD));
        assert_eq!(refused(long.as_bytes()), NotAMessage::HeadTooLarge);
    }
}
