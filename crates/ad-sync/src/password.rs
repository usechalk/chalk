//! Password generation for Active Directory accounts.

use chalk_model::config::AdPasswordConfig;
use chalk_model::error::{ChalkError, Result};
use rand::seq::SliceRandom;
use rand::RngExt;

/// Every placeholder [`generate_password`] fills in.
pub const PLACEHOLDERS: [&str; 6] = [
    "firstName",
    "lastName",
    "birthYear",
    "grade",
    "random4",
    "random6",
];

/// The random-digit placeholders and how many digits each stands for.
pub const RANDOM_DIGITS: [(&str, usize); 2] = [("random4", 4), ("random6", 6)];

/// The length of the random password used when no pattern is configured.
pub const DEFAULT_RANDOM_LENGTH: usize = 16;

/// Character classes a random password draws from. A password of at least
/// this many characters contains one of each, so it satisfies AD's default
/// complexity rule (three of four classes) every time rather than ~99% of
/// the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharClass {
    Upper,
    Lower,
    Digit,
    Symbol,
}

impl CharClass {
    pub const ALL: [CharClass; 4] = [
        CharClass::Upper,
        CharClass::Lower,
        CharClass::Digit,
        CharClass::Symbol,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            CharClass::Upper => "upper",
            CharClass::Lower => "lower",
            CharClass::Digit => "digit",
            CharClass::Symbol => "symbol",
        }
    }

    fn charset(&self) -> &'static [u8] {
        match self {
            CharClass::Upper => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            CharClass::Lower => b"abcdefghijklmnopqrstuvwxyz",
            CharClass::Digit => b"0123456789",
            CharClass::Symbol => b"!@#$%&*",
        }
    }

    pub fn of(c: char) -> Option<CharClass> {
        CharClass::ALL
            .into_iter()
            .find(|class| c.is_ascii() && class.charset().contains(&(c as u8)))
    }
}

/// Refuse a pattern with a placeholder this resolver does not know. An
/// unknown placeholder used to be left in the password literally, so a typo
/// such as `{lastname}` gave every account the same guessable prefix; the
/// run now fails before it touches the directory, naming the placeholder.
pub fn validate_pattern(pattern: &str) -> Result<()> {
    let mut rest = pattern;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            return Err(ChalkError::Config(format!(
                "AD password pattern has an unclosed placeholder: {pattern}"
            )));
        };
        let name = &after[..end];
        if !PLACEHOLDERS.contains(&name) {
            return Err(ChalkError::Config(format!(
                "AD password pattern uses unknown placeholder {{{name}}}; supported: {}",
                PLACEHOLDERS
                    .iter()
                    .map(|p| format!("{{{p}}}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

/// The initial password for a new account: the configured pattern padded
/// with random characters up to `min_length` CHARACTERS (not UTF-8 bytes:
/// counting bytes left a name like "José" short of the minimum), or a
/// random password when no pattern is configured.
pub fn policy_password(
    given_name: &str,
    family_name: &str,
    birth_year: Option<&str>,
    grade: Option<&str>,
    config: Option<&AdPasswordConfig>,
) -> String {
    let Some(config) = config else {
        return generate_random_password(DEFAULT_RANDOM_LENGTH);
    };
    let pw = generate_password(given_name, family_name, birth_year, grade, &config.pattern);
    let chars = pw.chars().count();
    if chars < config.min_length {
        let extra = generate_random_password(config.min_length - chars);
        format!("{pw}{extra}")
    } else {
        pw
    }
}

/// Generate a password from a template pattern.
///
/// Supported placeholders:
/// - `{firstName}` -- user's given name
/// - `{lastName}` -- user's family name
/// - `{birthYear}` -- user's birth year (or empty if unknown)
/// - `{grade}` -- user's grade level
/// - `{random4}` -- 4 random digits
/// - `{random6}` -- 6 random digits
pub fn generate_password(
    given_name: &str,
    family_name: &str,
    birth_year: Option<&str>,
    grade: Option<&str>,
    pattern: &str,
) -> String {
    let mut result = pattern.to_string();
    result = result.replace("{firstName}", given_name);
    result = result.replace("{lastName}", family_name);
    result = result.replace("{birthYear}", birth_year.unwrap_or(""));
    result = result.replace("{grade}", grade.unwrap_or(""));

    // Replace random digit placeholders
    for (name, count) in RANDOM_DIGITS {
        let token = format!("{{{name}}}");
        if result.contains(&token) {
            result = result.replace(&token, &random_digits(count));
        }
    }

    result
}

/// Generate a random password of the given length using letters, digits and
/// symbols, with at least one character of every [`CharClass`] when the
/// length allows (one of each first, the rest from the whole charset, then
/// shuffled).
pub fn generate_random_password(length: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&*";
    let mut rng = rand::rng();
    let mut chars: Vec<u8> = CharClass::ALL
        .iter()
        .take(length)
        .map(|class| {
            let set = class.charset();
            set[rng.random_range(0..set.len())]
        })
        .collect();
    while chars.len() < length {
        chars.push(CHARSET[rng.random_range(0..CHARSET.len())]);
    }
    chars.shuffle(&mut rng);
    chars.into_iter().map(char::from).collect()
}

/// Generate a string of random digits.
fn random_digits(count: usize) -> String {
    let mut rng = rand::rng();
    (0..count)
        .map(|_| rng.random_range(0..10).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_first_last() {
        let result = generate_password("John", "Doe", None, None, "{firstName}{lastName}");
        assert_eq!(result, "JohnDoe");
    }

    #[test]
    fn pattern_with_birth_year() {
        let result = generate_password("John", "Doe", Some("2010"), None, "{lastName}{birthYear}");
        assert_eq!(result, "Doe2010");
    }

    #[test]
    fn pattern_with_grade() {
        let result = generate_password("John", "Doe", None, Some("09"), "{lastName}{grade}!");
        assert_eq!(result, "Doe09!");
    }

    #[test]
    fn pattern_with_all_fields() {
        let result = generate_password(
            "Jane",
            "Smith",
            Some("2008"),
            Some("11"),
            "{firstName}.{lastName}{birthYear}#{grade}",
        );
        assert_eq!(result, "Jane.Smith2008#11");
    }

    #[test]
    fn pattern_missing_birth_year_replaced_empty() {
        let result = generate_password("John", "Doe", None, None, "{lastName}{birthYear}!");
        assert_eq!(result, "Doe!");
    }

    #[test]
    fn pattern_with_random4() {
        let result = generate_password("John", "Doe", None, None, "{lastName}{random4}");
        assert!(result.starts_with("Doe"));
        // "Doe" is 3 chars, plus 4 random digits = 7 chars
        assert_eq!(result.len(), 7);
        // Last 4 chars should be digits
        assert!(result[3..].chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn pattern_with_random6() {
        let result = generate_password("John", "Doe", None, None, "{random6}");
        assert_eq!(result.len(), 6);
        assert!(result.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn random_password_correct_length() {
        for len in [8, 12, 16, 24] {
            let pw = generate_random_password(len);
            assert_eq!(pw.len(), len);
        }
    }

    #[test]
    fn random_password_contains_valid_chars() {
        let pw = generate_random_password(100);
        let valid: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&*";
        for c in pw.chars() {
            assert!(
                valid.contains(c),
                "invalid character in random password: {c}"
            );
        }
    }

    #[test]
    fn random_password_not_all_same() {
        let pw = generate_random_password(20);
        let first = pw.chars().next().unwrap();
        // Extremely unlikely all 20 chars are the same
        assert!(pw.chars().any(|c| c != first));
    }

    /// Regression: random passwords could miss whole character classes
    /// (about 1 in 90 of the 16-character ones had no digit and no symbol)
    /// and fail AD's complexity rule on create.
    #[test]
    fn a_random_password_has_every_class() {
        for _ in 0..500 {
            let pw = generate_random_password(4);
            for class in CharClass::ALL {
                assert!(
                    pw.chars().any(|c| CharClass::of(c) == Some(class)),
                    "{pw} lacks {class:?}"
                );
            }
        }
        assert_eq!(generate_random_password(2).len(), 2);
        assert_eq!(generate_random_password(0), "");
    }

    /// Regression: padding counted UTF-8 bytes, so a multi-byte name left
    /// the password short of the minimum length in characters.
    #[test]
    fn padding_counts_characters_not_bytes() {
        let config = AdPasswordConfig {
            pattern: "{firstName}{lastName}".into(),
            min_length: 12,
        };
        let pw = policy_password("José", "Núñez", None, None, Some(&config));
        assert!(pw.starts_with("JoséNúñez"));
        assert_eq!(pw.chars().count(), 12);
        let long = policy_password(
            "Bartholomew",
            "Featherstonehaugh",
            None,
            None,
            Some(&config),
        );
        assert_eq!(long, "BartholomewFeatherstonehaugh", "never truncated");
        assert_eq!(
            policy_password("A", "B", None, None, None).len(),
            DEFAULT_RANDOM_LENGTH
        );
    }

    /// Regression: an unknown placeholder stayed in the password literally.
    #[test]
    fn an_unknown_placeholder_is_refused() {
        assert!(validate_pattern("{lastName}{birthYear}!").is_ok());
        assert!(validate_pattern("Welcome-{random6}").is_ok());
        assert!(validate_pattern("no placeholders").is_ok());
        let err = validate_pattern("{lastname}{random4}")
            .unwrap_err()
            .to_string();
        assert!(err.contains("{lastname}"), "{err}");
        assert!(validate_pattern("{lastName").is_err());
    }

    /// The resolver agrees with PasswordPatternResolution's literals.
    #[test]
    fn conforms_to_tla_password_pattern_resolution() {
        let spec = chalk_formal::Spec::load("PasswordPatternResolution");
        spec.assert_strings("AdPlaceholders", PLACEHOLDERS);
        spec.assert_mapping(
            "RandomDigits",
            RANDOM_DIGITS,
            |(name, _)| *name,
            |(_, n)| *n as i64,
        );
        spec.assert_int("DefaultRandomLength", DEFAULT_RANDOM_LENGTH as i64);
        let default_min = serde_json::from_str::<AdPasswordConfig>(r#"{"pattern":"x"}"#)
            .unwrap()
            .min_length;
        spec.assert_int("DefaultMinLength", default_min as i64);
        spec.assert_strings("RandomClasses", CharClass::ALL.map(|c| c.as_str()));
        for (name, digits) in RANDOM_DIGITS {
            let pw = generate_password("", "", None, None, &format!("{{{name}}}"));
            assert_eq!(pw.len(), digits);
        }
    }

    #[test]
    fn literal_text_preserved() {
        let result = generate_password("John", "Doe", None, None, "Welcome123!");
        assert_eq!(result, "Welcome123!");
    }
}
