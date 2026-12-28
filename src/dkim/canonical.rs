use ring::digest::{Context, Digest, SHA256};

use crate::message::Field;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Form {
    Simple,
    Relaxed,
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// Adds one field in the form in which it is signed (RFC 6376, 3.4), with its line end.
pub fn field(field: &Field, form: Form, out: &mut Vec<u8>) {
    match form {
        Form::Simple => out.extend_from_slice(field.raw()),
        Form::Relaxed => {
            out.extend(field.name().iter().map(u8::to_ascii_lowercase));
            out.push(b':');
            let start = out.len();
            for &byte in field.value() {
                match byte {
                    b'\r' | b'\n' => {}
                    b' ' | b'\t' => {
                        if out.len() > start && out.last() != Some(&b' ') {
                            out.push(b' ');
                        }
                    }
                    _ => out.push(byte),
                }
            }
            while out.len() > start && out.last() == Some(&b' ') {
                out.pop();
            }
            out.extend_from_slice(b"\r\n");
        }
    }
}

/// A body on its way into a hash. Empty lines wait until something follows them, because those
/// at the end do not count.
struct Body {
    /// One hash for each limit, with the bytes that still go in.
    hashes: Vec<(Context, u64)>,
    form: Form,
    waiting: usize,
    length: u64,
    /// What is not in the hashes yet. Many short lines go in together.
    held: Vec<u8>,
}

impl Body {
    const HELD: usize = 64 << 10;

    fn new(form: Form, limits: &[Option<u64>]) -> Self {
        let hash = |limit: &Option<u64>| (Context::new(&SHA256), limit.unwrap_or(u64::MAX));
        Self {
            hashes: limits.iter().map(hash).collect(),
            form,
            waiting: 0,
            length: 0,
            held: Vec::with_capacity(2 * Self::HELD),
        }
    }

    fn add(&mut self, bytes: &[u8]) {
        self.length += bytes.len() as u64;
        self.held.extend_from_slice(bytes);
        if self.held.len() >= Self::HELD {
            self.pass_on();
        }
    }

    fn pass_on(&mut self) {
        let length = self.held.len();
        for (hash, left) in self.hashes.iter_mut().filter(|(_, left)| *left > 0) {
            let taken = usize::try_from(*left).unwrap_or(length).min(length);
            hash.update(&self.held[..taken]);
            *left -= taken as u64;
        }
        self.held.clear();
    }

    /// Adds one line with its line end, and returns whether it was more than an empty line.
    fn line(&mut self, line: &[u8], scratch: &mut Vec<u8>) -> bool {
        let text = line.strip_suffix(b"\r\n").unwrap_or(line);
        let text = match self.form {
            Form::Simple => text,
            Form::Relaxed => {
                relax(text, scratch);
                scratch
            }
        };
        if text.is_empty() {
            self.waiting += 1;
            return false;
        }
        for _ in 0..self.waiting {
            self.add(b"\r\n");
        }
        self.waiting = 0;
        self.add(text);
        self.add(b"\r\n");
        true
    }

    fn finish(mut self) -> (Vec<Digest>, u64) {
        if self.length == 0 && self.form == Form::Simple {
            self.add(b"\r\n");
        }
        self.pass_on();
        let hashes = self.hashes.into_iter().map(|(hash, _)| hash.finish());
        (hashes.collect(), self.length)
    }

    fn is_so_far(&mut self, wanted: &[u8]) -> bool {
        self.pass_on();
        let (hash, _) = &self.hashes[0];
        hash.clone().finish().as_ref() == wanted
    }
}

fn relax(line: &[u8], out: &mut Vec<u8>) {
    out.clear();
    for &byte in line {
        if !is_blank(byte) {
            out.push(byte);
        } else if out.last() != Some(&b' ') {
            out.push(b' ');
        }
    }
    if out.last() == Some(&b' ') {
        out.pop();
    }
}

fn lines(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    body.split_inclusive(|&byte| byte == b'\n')
}

/// The hash of a body for each limit, and its length in the form in which it is signed.
pub fn body(body: &[u8], form: Form, limits: &[Option<u64>]) -> (Vec<Digest>, u64) {
    let mut hashed = Body::new(form, limits);
    let mut scratch = Vec::new();
    for line in lines(body) {
        hashed.line(line, &mut scratch);
    }
    hashed.finish()
}

/// Finds where the body ended when it was signed, if something was added below it. Returns the
/// number of lines after that. Only the last `most` lines are tried.
pub fn added_lines(body: &[u8], form: Form, hash: &[u8], most: usize) -> Option<usize> {
    let total = lines(body).count();
    let mut hashed = Body::new(form, &[None]);
    let (empty, _) = Body::new(form, &[None]).finish();
    if hashed.is_so_far(hash) || empty[0].as_ref() == hash {
        return Some(total);
    }
    let mut scratch = Vec::new();
    let mut found = None;
    for (index, line) in lines(body).enumerate() {
        let after = total - index - 1;
        let more = hashed.line(line, &mut scratch);
        if more && after <= most && hashed.is_so_far(hash) {
            found = Some(after);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Message;

    fn hash(text: &[u8]) -> Vec<u8> {
        ring::digest::digest(&SHA256, text).as_ref().to_vec()
    }

    fn one(text: &[u8], form: Form, limit: Option<u64>) -> (Digest, u64) {
        let (hashes, length) = body(text, form, &[None, limit]);
        (hashes[1], length)
    }

    fn signed(text: &str, form: Form) -> String {
        let message = Message::parse(format!("{text}\nFrom: x\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        for one in message.fields.iter().filter(|one| !one.is("From")) {
            field(one, form, &mut out);
        }
        String::from_utf8(out).unwrap()
    }

    /// The example of RFC 6376, 3.4.5.
    #[test]
    fn follows_the_example_of_the_standard() {
        let head = "A: X\nB : Y\t\n\tZ  ";
        assert_eq!(signed(head, Form::Relaxed), "a:X\r\nb:Y Z\r\n");
        assert_eq!(signed(head, Form::Simple), "A: X\r\nB : Y\t\r\n\tZ  \r\n");
        let text = b" C \r\nD \t E\r\n\r\n\r\n";
        assert_eq!(
            one(text, Form::Relaxed, None).0.as_ref(),
            hash(b" C\r\nD E\r\n")
        );
        assert_eq!(
            one(text, Form::Simple, None).0.as_ref(),
            hash(b" C \r\nD \t E\r\n")
        );
    }

    #[test]
    fn an_empty_body_is_a_case_of_its_own() {
        for text in [&b""[..], b"\r\n", b"\r\n\r\n"] {
            assert_eq!(one(text, Form::Simple, None).0.as_ref(), hash(b"\r\n"));
            assert_eq!(one(text, Form::Relaxed, None).0.as_ref(), hash(b""));
        }
        assert_eq!(one(b" \t\r\n", Form::Relaxed, None).0.as_ref(), hash(b""));
    }

    #[test]
    fn signs_only_the_given_length() {
        let (digest, length) = one(b"one\r\ntwo\r\n", Form::Simple, Some(5));
        assert_eq!((digest.as_ref(), length), (&hash(b"one\r\n")[..], 10));
    }

    #[test]
    fn finds_lines_that_were_added() {
        let text = b"one\r\n\r\ntwo\r\n-- \r\nlist\r\n";
        for form in [Form::Simple, Form::Relaxed] {
            assert_eq!(
                added_lines(text, form, &hash(b"one\r\n\r\ntwo\r\n"), 100),
                Some(2)
            );
            assert_eq!(
                added_lines(text, form, &hash(b"one\r\n\r\ntwo\r\n"), 1),
                None
            );
            assert_eq!(added_lines(text, form, &hash(b"other"), 100), None);
        }
        assert_eq!(
            added_lines(text, Form::Simple, &hash(b"\r\n"), 100),
            Some(5)
        );
        assert_eq!(added_lines(text, Form::Relaxed, &hash(b""), 100), Some(5));
    }
}
