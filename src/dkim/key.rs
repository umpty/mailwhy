use base64::Engine;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use num_bigint::BigUint;
use ring::signature::{ED25519, RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, UnparsedPublicKey};

use crate::tags::Tags;

const LEAST_BITS: usize = 1024;
const MOST_BITS: usize = 8192;
const EDWARDS_LENGTH: usize = 32;

/// Some programs leave the padding out, and most receivers accept that.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub fn decode(text: &str) -> Option<Vec<u8>> {
    BASE64.decode(text).ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Rsa,
    Edwards,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Material {
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
        whole: Vec<u8>,
    },
    Edwards([u8; EDWARDS_LENGTH]),
}

/// A DKIM key as it is published.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Key {
    pub material: Material,
    pub testing: bool,
    /// Only for a domain that is exactly the same (`t=s`).
    pub exact: bool,
    /// The hash algorithms that the key is for, when it says so.
    pub hashes: Option<Vec<String>>,
    /// The key says that it is not for mail.
    pub other_service: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// `p=` is there and empty.
    Revoked,
    /// The record has no `p=`.
    NoKey,
    /// The record is not a list of tags. Holds the part that is wrong.
    Tags(String),
    Version,
    /// A type other than `rsa` and `ed25519`.
    Type(String),
    /// `p=` is not Base64.
    Encoding,
    /// The key is shorter than it says it is: bytes there and bytes needed.
    CutOff(usize, usize),
    /// `p=` does not hold a key of its type.
    Structure,
}

impl Key {
    pub fn parse(record: &str) -> Result<Self, Unusable> {
        let tags = Tags::parse(record).map_err(Unusable::Tags)?;
        if let Some(version) = tags.get("v")
            && (version != "DKIM1" || tags.first() != Some("v"))
        {
            return Err(Unusable::Version);
        }
        let encoded = tags.packed("p").ok_or(Unusable::NoKey)?;
        if encoded.is_empty() {
            return Err(Unusable::Revoked);
        }
        let bytes = decode(&encoded);
        let material = match tags.get("k").unwrap_or("rsa") {
            "rsa" => {
                let bytes = match bytes {
                    Some(bytes) => bytes,
                    // A key that is cut off seldom ends where its encoding can.
                    None => encoded
                        .get(..encoded.len() - encoded.len() % 4)
                        .and_then(decode)
                        .filter(|bytes| matches!(rsa(bytes), Err(Unusable::CutOff(..))))
                        .ok_or(Unusable::Encoding)?,
                };
                rsa(&bytes)?
            }
            "ed25519" => Material::Edwards(
                bytes
                    .ok_or(Unusable::Encoding)?
                    .try_into()
                    .map_err(|_| Unusable::Structure)?,
            ),
            other => return Err(Unusable::Type(other.to_owned())),
        };
        let list = |name: &str| {
            tags.packed(name)
                .map(|value| value.split(':').map(ToOwned::to_owned).collect::<Vec<_>>())
        };
        let flags = list("t").unwrap_or_default();
        Ok(Self {
            material,
            testing: flags.iter().any(|flag| flag == "y"),
            exact: flags.iter().any(|flag| flag == "s"),
            hashes: list("h"),
            other_service: list("s").is_some_and(|services| {
                !services.iter().any(|name| name == "*" || name == "email")
            }),
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        match self.material {
            Material::Rsa { .. } => Algorithm::Rsa,
            Material::Edwards(_) => Algorithm::Edwards,
        }
    }

    /// The size of an RSA key. The other kind has only one size.
    pub fn bits(&self) -> Option<usize> {
        match &self.material {
            Material::Rsa { modulus, .. } => {
                let zeros = modulus
                    .first()
                    .map_or(0, |first| first.leading_zeros() as usize);
                Some(modulus.len() * 8 - zeros)
            }
            Material::Edwards(_) => None,
        }
    }

    pub fn is_too_short(&self) -> bool {
        self.bits().is_some_and(|bits| bits < LEAST_BITS)
    }

    /// Whether this program can check signatures made with the key.
    pub fn is_too_long(&self) -> bool {
        self.bits().is_some_and(|bits| bits > MOST_BITS)
    }

    /// Whether the signature was made for exactly this text with this key. `hash` is that of the
    /// text, which is all that the second algorithm signs (RFC 8463).
    pub fn verifies(&self, text: &[u8], hash: &[u8], signature: &[u8]) -> bool {
        match &self.material {
            Material::Rsa { whole, .. } => {
                UnparsedPublicKey::new(&RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, whole)
                    .verify(text, signature)
                    .is_ok()
            }
            Material::Edwards(key) => UnparsedPublicKey::new(&ED25519, key)
                .verify(hash, signature)
                .is_ok(),
        }
    }

    /// The hash that was signed. An RSA signature gives it back, but only to the key that belongs
    /// to it, so this tells a wrong key from a changed message.
    pub fn signed_hash(&self, signature: &[u8]) -> Option<Vec<u8>> {
        const BEFORE_HASH: &[u8] = &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let Material::Rsa {
            modulus, exponent, ..
        } = &self.material
        else {
            return None;
        };
        if modulus.len() > MOST_BITS / 8 || exponent.len() > 4 || signature.len() > modulus.len() {
            return None;
        }
        let modulus = BigUint::from_bytes_be(modulus);
        if modulus.bits() == 0 {
            return None;
        }
        let block = BigUint::from_bytes_be(signature)
            .modpow(&BigUint::from_bytes_be(exponent), &modulus)
            .to_bytes_be();
        let rest = block.strip_prefix(&[1])?;
        let padding = rest.iter().take_while(|&&byte| byte == 0xff).count();
        let hash = rest[padding..]
            .strip_prefix(&[0])?
            .strip_prefix(BEFORE_HASH)?;
        (padding >= 8 && hash.len() == 32).then(|| hash.to_vec())
    }
}

/// Reads an RSA key, with or without the wrapper that names its type.
fn rsa(bytes: &[u8]) -> Result<Material, Unusable> {
    const SEQUENCE: u8 = 0x30;
    const INTEGER: u8 = 0x02;
    const BITS: u8 = 0x03;
    const TYPE: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    let (outer, rest) = element(bytes, SEQUENCE)?;
    if !rest.is_empty() {
        return Err(Unusable::Structure);
    }
    let whole = if outer.first() == Some(&SEQUENCE) {
        let (kind, rest) = element(outer, SEQUENCE)?;
        if !kind.starts_with(TYPE) {
            return Err(Unusable::Structure);
        }
        let (bits, rest) = element(rest, BITS)?;
        if !rest.is_empty() {
            return Err(Unusable::Structure);
        }
        bits.strip_prefix(&[0]).ok_or(Unusable::Structure)?
    } else {
        bytes
    };
    let (numbers, _) = element(whole, SEQUENCE)?;
    let (modulus, rest) = element(numbers, INTEGER)?;
    let (exponent, rest) = element(rest, INTEGER)?;
    let positive = |number: &[u8]| {
        let start = number.iter().take_while(|&&byte| byte == 0).count();
        number[start..].to_vec()
    };
    let (modulus, exponent) = (positive(modulus), positive(exponent));
    if modulus.is_empty() || exponent.is_empty() || !rest.is_empty() {
        return Err(Unusable::Structure);
    }
    Ok(Material::Rsa {
        modulus,
        exponent,
        whole: whole.to_vec(),
    })
}

/// The content of the first element, and what follows it.
fn element(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8]), Unusable> {
    let [found, first, rest @ ..] = bytes else {
        return Err(Unusable::Structure);
    };
    if *found != tag {
        return Err(Unusable::Structure);
    }
    let (length, rest) = match first {
        0..=0x7f => (usize::from(*first), rest),
        0x81 if !rest.is_empty() => (usize::from(rest[0]), &rest[1..]),
        0x82 if rest.len() >= 2 => (usize::from(rest[0]) << 8 | usize::from(rest[1]), &rest[2..]),
        _ => return Err(Unusable::Structure),
    };
    if length > rest.len() {
        let head = bytes.len() - rest.len();
        return Err(Unusable::CutOff(bytes.len(), head + length));
    }
    Ok(rest.split_at(length))
}

#[cfg(test)]
pub(super) mod tests;
