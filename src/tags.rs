/// The `name=value` pairs of a DKIM or ARC field or of a DKIM key, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tags(Vec<(String, String)>);

impl Tags {
    /// Reads a list (RFC 6376, 3.2), or returns the part that is wrong. A name may be there once.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut tags: Vec<(String, String)> = Vec::new();
        for part in text.split(';') {
            let part = part.trim_matches(is_space);
            if part.is_empty() {
                continue;
            }
            let (name, value) = part.split_once('=').ok_or_else(|| part.to_owned())?;
            let name = name.trim_matches(is_space);
            let named = name.starts_with(|first: char| first.is_ascii_alphabetic())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
            if !named || tags.iter().any(|(known, _)| known == name) {
                return Err(part.to_owned());
            }
            tags.push((name.to_owned(), value.trim_matches(is_space).to_owned()));
        }
        Ok(Self(tags))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }

    /// The value without any white space, for encoded data and lists.
    pub fn packed(&self, name: &str) -> Option<String> {
        self.get(name).map(|value| {
            value
                .chars()
                .filter(|&character| !is_space(character))
                .collect()
        })
    }

    pub fn first(&self) -> Option<&str> {
        self.0.first().map(|(name, _)| name.as_str())
    }
}

pub fn is_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\r' | '\n')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_pairs() {
        let tags = Tags::parse(" v=1; a = b=c ;\r\n\th=x :\r\n y;").unwrap();
        assert_eq!(tags.first(), Some("v"));
        assert_eq!(tags.get("a"), Some("b=c"));
        assert_eq!(tags.packed("h").as_deref(), Some("x:y"));
        assert_eq!(tags.get("A"), None);
    }

    #[test]
    fn names_what_is_wrong() {
        for (text, wrong) in [
            ("v=1; a", "a"),
            ("v=1; v=2", "v=2"),
            ("=1", "=1"),
            ("a b=1", "a b=1"),
        ] {
            assert_eq!(Tags::parse(text), Err(wrong.to_owned()));
        }
    }
}
