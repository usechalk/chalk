//! Username generation for Active Directory accounts.

use crate::ou::{dn_eq, escape_dn_value, user_dn_for};
use chalk_core::config::AdSchemaFlavor;

/// The sAMAccountName length limit AD enforces.
pub const MAX_SAM_LEN: usize = 20;
/// The first counter appended on a collision (`jdoe`, then `jdoe2`).
pub const FIRST_SUFFIX: u32 = 2;
/// The base used when a name has no letters or digits at all, so a user is
/// never given an empty sAMAccountName (which AD rejects, and which would
/// collide into `2`, `3`, ... for everyone else without one).
pub const FALLBACK_BASE: &str = "user";

/// Generate a sAMAccountName from a user's first and last name.
///
/// Algorithm: first initial + last name, lowercased, non-alphanumeric chars
/// stripped ([`FALLBACK_BASE`] if nothing is left). Truncated to
/// [`MAX_SAM_LEN`] characters. If a collision exists in `existing` (compared
/// case-insensitively), the smallest counter from [`FIRST_SUFFIX`] up whose
/// candidate is free is appended, truncating the base to make room.
pub fn generate_sam_account_name(
    given_name: &str,
    family_name: &str,
    existing: &[String],
) -> String {
    let first_initial: String = given_name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(1)
        .flat_map(|c| c.to_lowercase())
        .collect();

    let last_clean: String = family_name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();

    let base = match format!("{first_initial}{last_clean}") {
        empty if empty.is_empty() => FALLBACK_BASE.to_string(),
        base => base,
    };
    let truncated = truncate_sam(&base, MAX_SAM_LEN);

    if !existing
        .iter()
        .any(|e| e.to_lowercase() == truncated.to_lowercase())
    {
        return truncated;
    }

    let mut counter = FIRST_SUFFIX;
    loop {
        let suffix = counter.to_string();
        let max_base_len = MAX_SAM_LEN - suffix.len();
        let candidate = format!("{}{}", truncate_sam(&base, max_base_len), suffix);
        if !existing
            .iter()
            .any(|e| e.to_lowercase() == candidate.to_lowercase())
        {
            return candidate;
        }
        counter += 1;
    }
}

/// Generate a User Principal Name (UPN) from first/last name and domain.
///
/// Format: `sam_account_name@domain`.
pub fn generate_upn(
    given_name: &str,
    family_name: &str,
    domain: &str,
    existing_sams: &[String],
) -> String {
    let sam = generate_sam_account_name(given_name, family_name, existing_sams);
    format!("{sam}@{domain}")
}

/// Truncate a string to at most `max_len` characters.
fn truncate_sam(s: &str, max_len: usize) -> String {
    s.chars().take(max_len).collect()
}

/// The DN for a new account. On Active Directory the RDN is the display
/// name, which two people can share (two "Maria Garcia"s in one grade): when
/// that DN is already taken by an account Chalk manages, or a create of this
/// user was already refused as taken, the CN becomes `display (sam)`, which
/// is unique because the sAMAccountName is. OpenLDAP's RDN is the uid, so it
/// is unique whenever the sAMAccountName is.
pub fn allocate_dn(
    schema: AdSchemaFlavor,
    sam: &str,
    display_name: &str,
    ou_dn: &str,
    taken_dns: &[String],
    refused_before: bool,
) -> String {
    let plain = user_dn_for(schema, sam, display_name, ou_dn);
    let taken = taken_dns.iter().any(|t| dn_eq(t, &plain));
    if schema == AdSchemaFlavor::ActiveDirectory && (taken || refused_before) {
        format!(
            "CN={},{ou_dn}",
            escape_dn_value(&format!("{display_name} ({sam})"))
        )
    } else {
        plain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_sam_generation() {
        let result = generate_sam_account_name("John", "Doe", &[]);
        assert_eq!(result, "jdoe");
    }

    #[test]
    fn collision_appends_number() {
        let existing = vec!["jdoe".to_string()];
        let result = generate_sam_account_name("John", "Doe", &existing);
        assert_eq!(result, "jdoe2");
    }

    #[test]
    fn multiple_collisions() {
        let existing = vec!["jdoe".to_string(), "jdoe2".to_string(), "jdoe3".to_string()];
        let result = generate_sam_account_name("John", "Doe", &existing);
        assert_eq!(result, "jdoe4");
    }

    #[test]
    fn special_characters_stripped() {
        let result = generate_sam_account_name("Mary-Jane", "O'Brien", &[]);
        assert_eq!(result, "mobrien");
    }

    #[test]
    fn case_insensitive_generation() {
        let result = generate_sam_account_name("JOHN", "DOE", &[]);
        assert_eq!(result, "jdoe");
    }

    #[test]
    fn spaces_in_name() {
        let result = generate_sam_account_name("Mary Jane", "Van Der Berg", &[]);
        assert_eq!(result, "mvanderberg");
    }

    #[test]
    fn truncation_at_20_chars() {
        let result = generate_sam_account_name("A", "Bartholomewsonstein", &[]);
        // "a" + "bartholomewsonstein" = 20 chars, fits exactly
        assert_eq!(result, "abartholomewsonstein");
        assert!(result.len() <= 20);
    }

    #[test]
    fn very_long_name_truncated() {
        let result = generate_sam_account_name("Alexander", "Bartholomewsonsteiner", &[]);
        assert!(result.len() <= 20);
    }

    #[test]
    fn collision_with_truncated_name() {
        let existing = vec!["abartholomewsonstein".to_string()];
        let result = generate_sam_account_name("A", "Bartholomewsonstein", &existing);
        // base is 20 chars, truncated to 19 to make room for "2" suffix
        assert_eq!(result, "abartholomewsonstei2");
        assert!(result.len() <= 20);
    }

    #[test]
    fn case_insensitive_collision_detection() {
        let existing = vec!["JDoe".to_string()];
        let result = generate_sam_account_name("John", "Doe", &existing);
        assert_eq!(result, "jdoe2");
    }

    #[test]
    fn upn_generation() {
        let result = generate_upn("John", "Doe", "example.com", &[]);
        assert_eq!(result, "jdoe@example.com");
    }

    #[test]
    fn upn_with_collision() {
        let existing = vec!["jdoe".to_string()];
        let result = generate_upn("John", "Doe", "example.com", &existing);
        assert_eq!(result, "jdoe2@example.com");
    }

    /// Regression: a name with no letters or digits produced an empty
    /// sAMAccountName (and then `2`, `3`, ... for the next ones).
    #[test]
    fn a_name_with_nothing_usable_falls_back() {
        assert_eq!(generate_sam_account_name("", "", &[]), "user");
        assert_eq!(generate_sam_account_name("-", "'", &[]), "user");
        assert_eq!(
            generate_sam_account_name("", "", &["user".to_string()]),
            "user2"
        );
    }

    #[test]
    fn two_digit_suffixes_still_fit() {
        let mut taken = vec!["abartholomewsonstein".to_string()];
        taken.extend((2..=9).map(|n| format!("abartholomewsonstei{n}")));
        let sam = generate_sam_account_name("A", "Bartholomewsonstein", &taken);
        assert_eq!(sam, "abartholomewsonste10");
        assert_eq!(sam.chars().count(), MAX_SAM_LEN);
    }

    #[test]
    fn a_shared_display_name_gets_a_disambiguated_cn() {
        let ou = "OU=09,DC=x";
        let first = allocate_dn(
            AdSchemaFlavor::ActiveDirectory,
            "mgarcia",
            "Maria Garcia",
            ou,
            &[],
            false,
        );
        assert_eq!(first, "CN=Maria Garcia,OU=09,DC=x");
        let second = allocate_dn(
            AdSchemaFlavor::ActiveDirectory,
            "mgarcia2",
            "Maria Garcia",
            ou,
            &["cn=maria garcia,ou=09,dc=x".to_string()],
            false,
        );
        assert_eq!(second, "CN=Maria Garcia (mgarcia2),OU=09,DC=x");
        let refused = allocate_dn(
            AdSchemaFlavor::ActiveDirectory,
            "jsmith2",
            "Jane Smith",
            ou,
            &[],
            true,
        );
        assert_eq!(refused, "CN=Jane Smith (jsmith2),OU=09,DC=x");
        let ldap = allocate_dn(
            AdSchemaFlavor::OpenLdap,
            "mgarcia2",
            "Maria Garcia",
            ou,
            &[first],
            true,
        );
        assert_eq!(ldap, "uid=mgarcia2,OU=09,DC=x");
    }

    /// The allocator agrees with the AdUsernameAllocation spec: its limits,
    /// and the literal cases TLC also checks against the modelled allocator.
    #[test]
    fn conforms_to_tla_ad_username_allocation() {
        use chalk_formal::Value;
        let spec = chalk_formal::Spec::load("AdUsernameAllocation");
        spec.assert_int("MaxSamLen", MAX_SAM_LEN as i64);
        spec.assert_int("FirstSuffix", FIRST_SUFFIX);
        spec.assert_value("FallbackBase", FALLBACK_BASE);
        let Value::Set(cases) = spec.value("AllocationCases") else {
            panic!("AllocationCases should be a set");
        };
        assert!(!cases.is_empty());
        for case in cases {
            let Value::Tuple(fields) = case else {
                panic!("each case is a tuple");
            };
            let [Value::Str(given), Value::Str(family), Value::Set(taken), Value::Str(want)] =
                fields.as_slice()
            else {
                panic!("case shape: <<given, family, taken, expected>>");
            };
            let taken: Vec<String> = taken
                .iter()
                .map(|t| match t {
                    Value::Str(t) => t.clone(),
                    other => panic!("taken names are strings: {other}"),
                })
                .collect();
            assert_eq!(
                &generate_sam_account_name(given, family, &taken),
                want,
                "generate_sam_account_name({given:?}, {family:?}, {taken:?})"
            );
        }
    }

    #[test]
    fn single_char_last_name() {
        let result = generate_sam_account_name("John", "X", &[]);
        assert_eq!(result, "jx");
    }
}
