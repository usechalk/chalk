//! Username generation for Google Workspace accounts.
//!
//! A username is `first initial + family name`, folded to the characters a
//! Google username may contain, with a number appended on a collision
//! (`jdoe`, `jdoe2`, `jdoe3`, …). `formal/tla/GoogleUsernameAllocation.tla`
//! models the allocation; its `BaseExamples` table is checked against
//! [`username_base`] below.

use std::collections::HashMap;

/// The longest local part (before the `@`) Google accepts for a username.
pub const MAX_LOCAL_PART_LEN: usize = 64;

/// The first number appended on a collision: `jdoe`, then `jdoe2`.
pub const FIRST_COLLISION_SUFFIX: u32 = 2;

/// The base used when a name contains nothing a username can carry (a name
/// written entirely in a non-Latin script, or a blank record), so the
/// account is `user@…`/`user2@…` rather than the invalid `@domain`.
pub const FALLBACK_BASE: &str = "user";

/// The ASCII spelling of a Latin letter with a diacritic (Latin-1 Supplement
/// and Latin Extended-A), lowercased. `None` for anything else.
///
/// Google usernames are ASCII. Keeping `é` (which `char::is_alphanumeric`
/// accepts) produced `jgarcía@…`, which Google rejects — and because a sync
/// stops at the first failed user, one accented name halted provisioning
/// for everyone after it.
fn ascii_fold(c: char) -> Option<&'static str> {
    Some(match c {
        'À'..='Å' | 'à'..='å' | 'Ā'..='ą' => "a",
        'Æ' | 'æ' => "ae",
        'Ç' | 'ç' | 'Ć'..='č' => "c",
        'Ð' | 'ð' | 'Ď'..='đ' => "d",
        'È'..='Ë' | 'è'..='ë' | 'Ē'..='ě' => "e",
        'Ĝ'..='ģ' => "g",
        'Ĥ'..='ħ' => "h",
        'Ì'..='Ï' | 'ì'..='ï' | 'Ĩ'..='ı' => "i",
        'Ĳ' | 'ĳ' => "ij",
        'Ĵ' | 'ĵ' => "j",
        'Ķ'..='ĸ' => "k",
        'Ĺ'..='ł' => "l",
        'Ñ' | 'ñ' | 'Ń'..='ŋ' => "n",
        'Ò'..='Ö' | 'Ø' | 'ò'..='ö' | 'ø' | 'Ō'..='ő' => "o",
        'Œ' | 'œ' => "oe",
        'Ŕ'..='ř' => "r",
        'Ś'..='š' | 'ſ' => "s",
        'ß' => "ss",
        'Ţ'..='ŧ' => "t",
        'Þ' | 'þ' => "th",
        'Ù'..='Ü' | 'ù'..='ü' | 'Ũ'..='ų' => "u",
        'Ŵ' | 'ŵ' => "w",
        'Ý' | 'ý' | 'ÿ' | 'Ŷ'..='Ÿ' => "y",
        'Ź'..='ž' => "z",
        _ => return None,
    })
}

/// Lowercase ASCII letters and digits only, with accented Latin letters
/// folded to their ASCII spelling and everything else dropped.
fn clean(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if let Some(folded) = ascii_fold(c) {
            out.push_str(folded);
        }
    }
    out
}

/// The collision-free part of a username: first initial plus family name,
/// folded to ASCII, or [`FALLBACK_BASE`] when nothing usable remains.
pub fn username_base(given_name: &str, family_name: &str) -> String {
    let mut base: String = clean(given_name).chars().take(1).collect();
    base.push_str(&clean(family_name));
    if base.is_empty() {
        FALLBACK_BASE.to_string()
    } else {
        base
    }
}

/// The local part for `base` with an optional collision number, truncating
/// the base so the whole thing fits in [`MAX_LOCAL_PART_LEN`].
fn local_part(base: &str, suffix: Option<u32>) -> String {
    let digits = suffix.map(|n| n.to_string()).unwrap_or_default();
    let keep = MAX_LOCAL_PART_LEN
        .saturating_sub(digits.len())
        .min(base.len());
    // `base` is ASCII, so any byte index is a char boundary.
    format!("{}{digits}", &base[..keep])
}

/// Hands out usernames that are unique, case-insensitively, against a set of
/// addresses already in use and against everything it has handed out.
///
/// A map rather than a scan of a slice per candidate: provisioning a whole
/// district at once allocates tens of thousands of names. It counts the
/// holders of each address, so one holder letting it go
/// ([`allocate_for`](Self::allocate_for)) leaves it taken while another
/// still holds it.
#[derive(Debug, Clone)]
pub struct UsernameAllocator {
    domain: String,
    taken: HashMap<String, usize>,
}

impl UsernameAllocator {
    /// An allocator for `domain` that will avoid every address in `existing`.
    pub fn new<I, S>(domain: &str, existing: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut taken = HashMap::new();
        for e in existing {
            *taken.entry(e.as_ref().to_lowercase()).or_insert(0) += 1;
        }
        Self {
            domain: domain.to_string(),
            taken,
        }
    }

    fn is_taken(&self, email: &str) -> bool {
        self.taken.contains_key(&email.to_lowercase())
    }

    /// Allocate the first free address for this person, in the order
    /// `base`, `base2`, `base3`, …, and mark it taken.
    pub fn allocate(&mut self, given_name: &str, family_name: &str) -> String {
        let base = username_base(given_name, family_name);
        let mut suffix = None;
        loop {
            let candidate = format!("{}@{}", local_part(&base, suffix), self.domain);
            if !self.is_taken(&candidate) {
                self.taken.insert(candidate.to_lowercase(), 1);
                return candidate;
            }
            suffix = Some(suffix.map_or(FIRST_COLLISION_SUFFIX, |n| n + 1));
        }
    }

    /// [`allocate`](Self::allocate) for a person who already holds `own`:
    /// the address an earlier create planned for them and could not use
    /// (a conflict). They let it go first, so with the same name they get it
    /// back, and are never moved past an address Google holds (`jdoe@` to
    /// `jdoe2@`) by their own reservation. It stays taken while anyone else
    /// Chalk knows still holds it.
    pub fn allocate_for(
        &mut self,
        given_name: &str,
        family_name: &str,
        own: Option<&str>,
    ) -> String {
        if let Some(own) = own {
            let key = own.to_lowercase();
            if let Some(holders) = self.taken.get_mut(&key) {
                *holders -= 1;
                if *holders == 0 {
                    self.taken.remove(&key);
                }
            }
        }
        self.allocate(given_name, family_name)
    }
}

/// Generate a unique username from first/last name and domain.
///
/// Algorithm: first_initial + last_name + optional_number@domain.
/// If a collision exists in `existing` (compared case-insensitively), an
/// incrementing number starting at [`FIRST_COLLISION_SUFFIX`] is appended.
pub fn generate_username(
    given_name: &str,
    family_name: &str,
    domain: &str,
    existing: &[String],
) -> String {
    UsernameAllocator::new(domain, existing).allocate(given_name, family_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_username_generation() {
        let result = generate_username("John", "Doe", "school.edu", &[]);
        assert_eq!(result, "jdoe@school.edu");
    }

    #[test]
    fn collision_appends_number() {
        let existing = vec!["jdoe@school.edu".to_string()];
        let result = generate_username("John", "Doe", "school.edu", &existing);
        assert_eq!(result, "jdoe2@school.edu");
    }

    #[test]
    fn multiple_collisions() {
        let existing = vec![
            "jdoe@school.edu".to_string(),
            "jdoe2@school.edu".to_string(),
            "jdoe3@school.edu".to_string(),
        ];
        let result = generate_username("John", "Doe", "school.edu", &existing);
        assert_eq!(result, "jdoe4@school.edu");
    }

    #[test]
    fn special_characters_stripped() {
        let result = generate_username("Mary-Jane", "O'Brien", "school.edu", &[]);
        assert_eq!(result, "mobrien@school.edu");
    }

    #[test]
    fn ascii_names_are_unchanged() {
        let result = generate_username("Jose", "Garcia", "school.edu", &[]);
        assert_eq!(result, "jgarcia@school.edu");
    }

    /// Regression: `é` passed `is_alphanumeric`, so the username came out as
    /// `jgarcía@…`, which Google rejects.
    #[test]
    fn accented_latin_letters_fold_to_ascii() {
        assert_eq!(
            generate_username("José", "García", "school.edu", &[]),
            "jgarcia@school.edu"
        );
        assert_eq!(
            generate_username("Zoë", "Ångström", "school.edu", &[]),
            "zangstrom@school.edu"
        );
        assert_eq!(
            generate_username("Ólafur", "Þórðarson", "school.edu", &[]),
            "othordarson@school.edu"
        );
        assert_eq!(username_base("Łukasz", "Wąsowski"), "lwasowski");
        assert_eq!(username_base("Søren", "Kierkegaard"), "skierkegaard");
        assert_eq!(username_base("Hans", "Großmann"), "hgrossmann");
        // A decomposed accent (e + U+0301) keeps the letter, drops the mark.
        assert_eq!(username_base("Rene\u{301}e", "Lee"), "rlee");
    }

    /// Regression: a name with no Latin letters produced the address
    /// `@school.edu`.
    #[test]
    fn a_name_with_nothing_usable_falls_back_to_a_valid_base() {
        assert_eq!(
            generate_username("李", "王", "school.edu", &[]),
            "user@school.edu"
        );
        assert_eq!(
            generate_username("", "", "school.edu", &["user@school.edu".to_string()]),
            "user2@school.edu"
        );
        // A family name alone is still a username.
        assert_eq!(username_base("", "Smith"), "smith");
    }

    /// Regression: an over-long hyphenated family name produced a local part
    /// past Google's 64-character limit.
    #[test]
    fn the_local_part_never_exceeds_googles_limit() {
        let family = "a".repeat(100);
        let first = generate_username("Bo", &family, "school.edu", &[]);
        let local = first.split('@').next().unwrap();
        assert_eq!(local.len(), MAX_LOCAL_PART_LEN);

        let second = generate_username("Bo", &family, "school.edu", std::slice::from_ref(&first));
        let local = second.split('@').next().unwrap();
        assert_eq!(local.len(), MAX_LOCAL_PART_LEN);
        assert!(local.ends_with('2'), "{local}");
        assert_ne!(first, second);
    }

    #[test]
    fn case_insensitive_generation() {
        let result = generate_username("JOHN", "DOE", "school.edu", &[]);
        assert_eq!(result, "jdoe@school.edu");
    }

    #[test]
    fn spaces_in_name() {
        let result = generate_username("Mary Jane", "Van Der Berg", "school.edu", &[]);
        assert_eq!(result, "mvanderberg@school.edu");
    }

    #[test]
    fn single_char_last_name() {
        let result = generate_username("John", "X", "school.edu", &[]);
        assert_eq!(result, "jx@school.edu");
    }

    #[test]
    fn case_insensitive_collision_detection() {
        // Existing entry has uppercase; generated candidate is lowercase.
        // Should detect the collision and append a number.
        let existing = vec!["JDoe@school.edu".to_string()];
        let result = generate_username("John", "Doe", "school.edu", &existing);
        assert_eq!(result, "jdoe2@school.edu");
    }

    #[test]
    fn case_insensitive_collision_detection_mixed() {
        let existing = vec![
            "JDOE@school.edu".to_string(),
            "jDoE2@school.edu".to_string(),
        ];
        let result = generate_username("John", "Doe", "school.edu", &existing);
        assert_eq!(result, "jdoe3@school.edu");
    }

    #[test]
    fn an_allocator_never_hands_out_the_same_address_twice() {
        let mut alloc = UsernameAllocator::new("school.edu", ["JDoe@School.edu"]);
        let got: Vec<String> = (0..4).map(|_| alloc.allocate("John", "Doe")).collect();
        assert_eq!(
            got,
            [
                "jdoe2@school.edu",
                "jdoe3@school.edu",
                "jdoe4@school.edu",
                "jdoe5@school.edu"
            ]
        );
    }

    /// A retried create keeps its planned address: it used to be counted as
    /// taken by the person themself, which would have moved them on to
    /// `jdoe2@` past the account that holds `jdoe@`.
    #[test]
    fn a_retry_gets_its_own_address_back_and_no_one_else_does() {
        let mut alloc =
            UsernameAllocator::new("school.edu", ["JDoe@school.edu", "jsmith@school.edu"]);
        assert_eq!(
            alloc.allocate_for("John", "Doe", Some("JDoe@school.edu")),
            "jdoe@school.edu"
        );
        assert_eq!(alloc.allocate("Jane", "Doe"), "jdoe2@school.edu");
        // A name change since: the old address is let go, the new base used.
        let mut alloc = UsernameAllocator::new("school.edu", ["jdoe@school.edu"]);
        assert_eq!(
            alloc.allocate_for("Jim", "Smith", Some("jdoe@school.edu")),
            "jsmith@school.edu"
        );
        assert_eq!(alloc.allocate("Jo", "Doe"), "jdoe@school.edu");
        // A held jdoe2@ comes back as jdoe@ once jdoe@ is no longer Chalk's.
        let mut alloc = UsernameAllocator::new("school.edu", ["jdoe2@school.edu"]);
        assert_eq!(
            alloc.allocate_for("John", "Doe", Some("jdoe2@school.edu")),
            "jdoe@school.edu"
        );
        // An address another user's record also holds (Chalk adopted the
        // account for them) is not let go: the retry plans the next one.
        let mut alloc =
            UsernameAllocator::new("school.edu", ["jdoe@school.edu", "JDoe@school.edu"]);
        assert_eq!(
            alloc.allocate_for("John", "Doe", Some("jdoe@school.edu")),
            "jdoe2@school.edu"
        );
        assert_eq!(alloc.allocate("Jo", "Doe"), "jdoe3@school.edu");
    }

    #[test]
    fn allocation_is_deterministic() {
        let existing = vec!["jdoe@school.edu".to_string()];
        let a = generate_username("Jane", "Doe", "school.edu", &existing);
        let b = generate_username("Jane", "Doe", "school.edu", &existing);
        assert_eq!(a, b);
    }

    #[test]
    fn conforms_to_tla_google_username_allocation() {
        use chalk_formal::Value;
        let spec = chalk_formal::Spec::load("GoogleUsernameAllocation");
        spec.assert_int("FirstCollisionSuffix", FIRST_COLLISION_SUFFIX);
        spec.assert_int(
            "MaxLocalPartLen",
            i64::try_from(MAX_LOCAL_PART_LEN).unwrap(),
        );
        spec.assert_value("FallbackBase", FALLBACK_BASE);
        let Value::Set(examples) = spec.value("BaseExamples") else {
            panic!("BaseExamples should be a set");
        };
        assert!(!examples.is_empty());
        for example in examples {
            let Value::Tuple(parts) = &example else {
                panic!("{example} should be <<given, family, base>>");
            };
            let [Value::Str(given), Value::Str(family), Value::Str(base)] = parts.as_slice() else {
                panic!("{example} should be <<given, family, base>>");
            };
            assert_eq!(
                &username_base(given, family),
                base,
                "username_base({given:?}, {family:?})"
            );
        }
    }
}
