use super::*;

fn field(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let mut out = vec![tag];
    match u8::try_from(length) {
        Ok(short @ 0..=0x7f) => out.push(short),
        Ok(long) => out.extend([0x81, long]),
        Err(_) => out.extend([
            0x82,
            u8::try_from(length >> 8).unwrap(),
            u8::try_from(length & 255).unwrap(),
        ]),
    }
    out.extend_from_slice(content);
    out
}

fn numbers(modulus: &[u8]) -> Vec<u8> {
    field(0x30, &[field(2, modulus), field(2, &[1, 0, 1])].concat())
}

pub(in crate::dkim) fn wrapped(modulus: &[u8]) -> Vec<u8> {
    let kind = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let bits = [&[0], &numbers(modulus)[..]].concat();
    field(0x30, &[field(0x30, &kind), field(3, &bits)].concat())
}

fn record(bytes: &[u8]) -> String {
    format!("v=DKIM1; p={}", BASE64.encode(bytes))
}

fn bits(bytes: &[u8]) -> Result<Option<usize>, Unusable> {
    Key::parse(&record(bytes)).map(|key| key.bits())
}

#[test]
fn reads_keys_with_and_without_a_wrapper() {
    let modulus = [&[0][..], &[0xc5; 256]].concat();
    assert_eq!(bits(&wrapped(&modulus)), Ok(Some(2048)));
    assert_eq!(bits(&numbers(&modulus)), Ok(Some(2048)));
    assert_eq!(bits(&wrapped(&[0x01; 64])), Ok(Some(505)));
    assert!(
        Key::parse(&record(&wrapped(&[0x7f; 64])))
            .unwrap()
            .is_too_short()
    );
    let long = Key::parse(&record(&wrapped(&[0x7f; 1100]))).unwrap();
    assert!(long.is_too_long() && long.signed_hash(&[1; 1100]).is_none());
}

#[test]
fn says_how_a_key_is_damaged() {
    let whole = wrapped(&[0x55; 256]);
    let size = whole.len();
    assert_eq!(bits(&whole[..180]), Err(Unusable::CutOff(180, size)));
    let encoded = record(&whole);
    assert!(
        matches!(Key::parse(&encoded[..201]), Err(Unusable::CutOff(_, needed)) if needed == size)
    );
    assert_eq!(
        bits(&[whole.clone(), vec![0]].concat()),
        Err(Unusable::Structure)
    );
    assert_eq!(bits(b"\x30"), Err(Unusable::Structure));
    assert_eq!(bits(&numbers(&[0, 0])), Err(Unusable::Structure));
    let mut other = whole;
    other[8] = 0x07;
    assert_eq!(bits(&other), Err(Unusable::Structure));
    for text in ["p=A\u{fffd}", "p=AA\u{fc}A", "p=\u{202e}"] {
        assert_eq!(Key::parse(text).err(), Some(Unusable::Encoding), "{text}");
    }
    assert_eq!(Key::parse("p=AA AA").err(), Some(Unusable::Structure));
}

#[test]
fn every_cut_and_every_changed_byte_is_survived() {
    let whole = wrapped(&[0x55; 128]);
    for end in 0..whole.len() {
        assert!(bits(&whole[..end]).is_err());
    }
    for at in 0..whole.len() {
        for value in [0, 1, 0x7f, 0x80, 0x82, 0xff] {
            let mut changed = whole.clone();
            changed[at] = value;
            if let Ok(key) = Key::parse(&record(&changed)) {
                assert!(!key.verifies(b"text", &[0; 32], &[1; 128]));
                assert_eq!(key.signed_hash(&[1; 128]), None);
            }
        }
    }
}
