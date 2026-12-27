use std::net::IpAddr;

const LONGEST_NAME: usize = 253;
const LONGEST_LABEL: usize = 63;

/// Returns a domain name in the form in which names are compared here: lower case, ASCII and
/// without the final dot. Returns nothing for text that cannot be the domain of an address.
pub fn domain(text: &str) -> Option<String> {
    let text = text.trim();
    let text = text.strip_suffix('.').unwrap_or(text);
    let name = if text.is_ascii() {
        text.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii(text).ok()?
    };
    let plain = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    (plain && is_name(&name) && name.parse::<IpAddr>().is_err()).then_some(name)
}

/// Whether the text can be asked for in DNS, whatever characters are in it.
pub fn is_name(text: &str) -> bool {
    (1..=LONGEST_NAME).contains(&text.len())
        && text
            .split('.')
            .all(|label| (1..=LONGEST_LABEL).contains(&label.len()))
}

/// The registered domain by the Public Suffix List, or the name itself when it has none.
pub fn registered(name: &str) -> String {
    psl::domain_str(name).unwrap_or(name).to_owned()
}

/// Whether both names belong to the same registered domain.
pub fn same_owner(one: &str, other: &str) -> bool {
    registered(one) == registered(other)
}

/// Whether the name is the parent, or lies below it.
pub fn is_within(name: &str, parent: &str) -> bool {
    name == parent
        || name
            .strip_suffix(parent)
            .is_some_and(|start| start.ends_with('.'))
}

/// The name under which the host names of an address are looked up.
pub fn reverse(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => {
            let [a, b, c, d] = address.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(address) => {
            let digits: Vec<String> = nibbles(&address.octets()).rev().collect();
            format!("{}.ip6.arpa", digits.join("."))
        }
    }
}

/// The hexadecimal digits of an address of version 6, one by one.
pub fn nibbles(octets: &[u8; 16]) -> impl DoubleEndedIterator<Item = String> + '_ {
    octets
        .iter()
        .flat_map(|octet| [octet >> 4, octet & 15])
        .map(|digit| format!("{digit:x}"))
}

/// Whether an address can be that of a server on the internet, as far as its number tells.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [a, b, ..] = address.octets();
            !(address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_unspecified()
                || address.is_multicast()
                || address.is_broadcast()
                || a == 0
                || (a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(address) => {
            let first = address.segments()[0];
            address
                .to_ipv4_mapped()
                .is_none_or(|mapped| is_public(IpAddr::V4(mapped)))
                && !(address.is_loopback()
                    || address.is_unspecified()
                    || address.is_multicast()
                    || (first & 0xfe00) == 0xfc00
                    || (first & 0xffc0) == 0xfe80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brings_names_into_one_form() {
        assert_eq!(domain("Example.COM."), Some("example.com".into()));
        assert_eq!(
            domain("b\u{fc}cher.example"),
            Some("xn--bcher-kva.example".into())
        );
        for wrong in [
            "",
            ".",
            "a..b",
            "192.0.2.1",
            "a b.c",
            "x\u{1b}[2J.example",
            "[192.0.2.1]",
        ] {
            assert_eq!(domain(wrong), None, "{wrong}");
        }
        assert_eq!(domain(&format!("{}.example", "a".repeat(64))), None);
        assert_eq!(domain(&vec!["abc"; 80].join(".")), None);
    }

    #[test]
    fn knows_the_registered_domain() {
        assert_eq!(registered("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registered("co.uk"), "co.uk");
        assert!(same_owner("mx1.example.com", "example.com"));
        assert!(!same_owner("one.co.uk", "two.co.uk"));
        assert!(is_within("a.example.com", "example.com"));
        assert!(!is_within("notexample.com", "example.com"));
    }

    #[test]
    fn turns_addresses_around() {
        let four = "192.0.2.7".parse().unwrap();
        assert_eq!(reverse(four), "7.2.0.192.in-addr.arpa");
        let six = "2001:db8::cb01".parse().unwrap();
        assert!(reverse(six).starts_with("1.0.b.c.0.0."));
        assert!(reverse(six).ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"));
    }

    #[test]
    fn tells_inside_from_outside() {
        for inside in [
            "10.1.2.3",
            "127.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public(inside.parse().unwrap()), "{inside}");
        }
        for outside in [
            "203.0.113.9",
            "100.128.0.1",
            "2a01:4f8::1",
            "::ffff:203.0.113.9",
        ] {
            assert!(is_public(outside.parse().unwrap()), "{outside}");
        }
    }
}
