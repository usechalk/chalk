//! Default password generation from user/demographics data using configurable patterns.

use crate::error::{ChalkError, Result};
use crate::models::common::RoleType;
use crate::models::demographics::Demographics;
use crate::models::user::User;

/// Every placeholder [`PasswordGenerator`] resolves. Anything else in braces
/// is an error, never a literal: a typo must not become everyone's password.
pub const PLACEHOLDERS: [&str; 9] = [
    "firstName",
    "lastName",
    "username",
    "identifier",
    "email",
    "sourcedId",
    "birthYear",
    "birthDate",
    "grade",
];

/// Every role a roster user can have, as `default_password_roles` names it.
pub const ROLES: [RoleType; 7] = [
    RoleType::Administrator,
    RoleType::Aide,
    RoleType::Guardian,
    RoleType::Parent,
    RoleType::Proctor,
    RoleType::Student,
    RoleType::Teacher,
];

/// What a user's stored password hash looks like to a default-password
/// generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingPassword {
    /// `NULL`: never set.
    None,
    /// `''`: cleared.
    Empty,
    /// A real hash: the user has a password (generated or chosen).
    Set,
}

impl ExistingPassword {
    pub const ALL: [ExistingPassword; 3] = [
        ExistingPassword::None,
        ExistingPassword::Empty,
        ExistingPassword::Set,
    ];

    pub fn of(hash: Option<&str>) -> Self {
        match hash {
            None => ExistingPassword::None,
            Some("") => ExistingPassword::Empty,
            Some(_) => ExistingPassword::Set,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ExistingPassword::None => "none",
            ExistingPassword::Empty => "empty",
            ExistingPassword::Set => "set",
        }
    }
}

/// Whether a default-password generator writes over `existing`: always when
/// there is no password, and over a real one only when the operator forced
/// it. The write itself must be the matching conditional
/// (`set_password_hash_if_absent` unless forced), so a password the user
/// chooses while the generator runs is not overwritten by a decision made
/// before they chose it.
pub fn needs_default_password(existing: ExistingPassword, force: bool) -> bool {
    force || existing != ExistingPassword::Set
}

/// Generates passwords from a pattern string by resolving placeholders
/// against User and Demographics data.
pub struct PasswordGenerator<'a> {
    pattern: &'a str,
    roles: &'a [String],
}

impl<'a> PasswordGenerator<'a> {
    /// Create a new generator with the given pattern and allowed roles.
    pub fn new(pattern: &'a str, roles: &'a [String]) -> Self {
        Self { pattern, roles }
    }

    /// Check whether a user's role matches the configured roles. An empty
    /// role list matches nobody.
    pub fn matches_role(&self, user: &User) -> bool {
        self.matches(&user.role)
    }

    fn matches(&self, role: &RoleType) -> bool {
        let role_str = role_to_string(role);
        self.roles.iter().any(|r| r.eq_ignore_ascii_case(role_str))
    }

    /// Generate a password for a user by resolving all placeholders in the pattern.
    ///
    /// Returns `Err` if a placeholder references data that is not available
    /// (e.g., `{birthYear}` when no demographics are provided).
    pub fn generate_for_user(
        &self,
        user: &User,
        demographics: Option<&Demographics>,
    ) -> Result<String> {
        let mut result = self.pattern.to_string();
        let mut pos = 0;

        while let Some(start) = result[pos..].find('{') {
            let start = pos + start;
            let end = result[start..]
                .find('}')
                .map(|i| start + i)
                .ok_or_else(|| {
                    ChalkError::Config(format!(
                        "unclosed placeholder in password pattern: {}",
                        self.pattern
                    ))
                })?;

            let placeholder = &result[start + 1..end];
            let value = resolve_placeholder(placeholder, user, demographics)?;

            result.replace_range(start..=end, &value);
            pos = start + value.len();
        }

        if result.is_empty() {
            return Err(ChalkError::Config(
                "password pattern resolved to empty string".into(),
            ));
        }

        Ok(result)
    }
}

fn resolve_placeholder(
    placeholder: &str,
    user: &User,
    demographics: Option<&Demographics>,
) -> Result<String> {
    match placeholder {
        "firstName" => Ok(user.given_name.clone()),
        "lastName" => Ok(user.family_name.clone()),
        "username" => Ok(user.username.clone()),
        "identifier" => user
            .identifier
            .clone()
            .ok_or_else(|| missing_field_error("identifier", &user.sourced_id)),
        "email" => user
            .email
            .clone()
            .ok_or_else(|| missing_field_error("email", &user.sourced_id)),
        "sourcedId" => Ok(user.sourced_id.clone()),
        "birthYear" => {
            let demo = demographics
                .ok_or_else(|| missing_field_error("demographics (birthYear)", &user.sourced_id))?;
            let date = demo
                .birth_date
                .ok_or_else(|| missing_field_error("birth_date", &user.sourced_id))?;
            Ok(date.format("%Y").to_string())
        }
        "birthDate" => {
            let demo = demographics
                .ok_or_else(|| missing_field_error("demographics (birthDate)", &user.sourced_id))?;
            let date = demo
                .birth_date
                .ok_or_else(|| missing_field_error("birth_date", &user.sourced_id))?;
            Ok(date.format("%m%d").to_string())
        }
        "grade" => user
            .grades
            .first()
            .cloned()
            .ok_or_else(|| missing_field_error("grade", &user.sourced_id)),
        _ => Err(ChalkError::Config(format!(
            "unknown password placeholder: {{{placeholder}}}"
        ))),
    }
}

fn missing_field_error(field: &str, user_id: &str) -> ChalkError {
    ChalkError::Config(format!(
        "password pattern requires {field} but it is missing for user {user_id}"
    ))
}

fn role_to_string(role: &RoleType) -> &'static str {
    match role {
        RoleType::Administrator => "administrator",
        RoleType::Aide => "aide",
        RoleType::Guardian => "guardian",
        RoleType::Parent => "parent",
        RoleType::Proctor => "proctor",
        RoleType::Student => "student",
        RoleType::Teacher => "teacher",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::common::Status;
    use chrono::{NaiveDate, TimeZone, Utc};

    fn sample_user() -> User {
        User {
            sourced_id: "user-002".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            username: "asmith".to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "Alice".to_string(),
            family_name: "Smith".to_string(),
            middle_name: None,
            role: RoleType::Student,
            identifier: Some("S001".to_string()),
            email: Some("asmith@springfield.edu".to_string()),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["org-001".to_string()],
            grades: vec!["09".to_string()],
        }
    }

    fn sample_demographics() -> Demographics {
        Demographics {
            sourced_id: "user-002".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            birth_date: Some(NaiveDate::from_ymd_opt(2009, 3, 15).unwrap()),
            sex: None,
            american_indian_or_alaska_native: None,
            asian: None,
            black_or_african_american: None,
            native_hawaiian_or_other_pacific_islander: None,
            white: None,
            demographic_race_two_or_more_races: None,
            hispanic_or_latino_ethnicity: None,
            country_of_birth_code: None,
            state_of_birth_abbreviation: None,
            city_of_birth: None,
            public_school_residence_status: None,
        }
    }

    #[test]
    fn generate_last_name_birth_year() {
        let roles: Vec<String> = vec!["student".into()];
        let gen = PasswordGenerator::new("{lastName}{birthYear}", &roles);
        let user = sample_user();
        let demo = sample_demographics();
        let password = gen.generate_for_user(&user, Some(&demo)).unwrap();
        assert_eq!(password, "Smith2009");
    }

    #[test]
    fn generate_first_name_dot_identifier() {
        let roles: Vec<String> = vec!["student".into()];
        let gen = PasswordGenerator::new("{firstName}.{identifier}", &roles);
        let user = sample_user();
        let password = gen.generate_for_user(&user, None).unwrap();
        assert_eq!(password, "Alice.S001");
    }

    #[test]
    fn generate_username_birth_date() {
        let roles: Vec<String> = vec!["student".into()];
        let gen = PasswordGenerator::new("{username}{birthDate}", &roles);
        let user = sample_user();
        let demo = sample_demographics();
        let password = gen.generate_for_user(&user, Some(&demo)).unwrap();
        assert_eq!(password, "asmith0315");
    }

    #[test]
    fn generate_sourced_id_only() {
        let gen = PasswordGenerator::new("{sourcedId}", &[]);
        let user = sample_user();
        let password = gen.generate_for_user(&user, None).unwrap();
        assert_eq!(password, "user-002");
    }

    #[test]
    fn generate_email_only() {
        let gen = PasswordGenerator::new("{email}", &[]);
        let user = sample_user();
        let password = gen.generate_for_user(&user, None).unwrap();
        assert_eq!(password, "asmith@springfield.edu");
    }

    #[test]
    fn generate_grade_placeholder() {
        let gen = PasswordGenerator::new("{lastName}{grade}", &[]);
        let user = sample_user();
        let password = gen.generate_for_user(&user, None).unwrap();
        assert_eq!(password, "Smith09");
    }

    #[test]
    fn generate_plain_text_prefix() {
        let gen = PasswordGenerator::new("chalk-{username}-{birthYear}", &[]);
        let user = sample_user();
        let demo = sample_demographics();
        let password = gen.generate_for_user(&user, Some(&demo)).unwrap();
        assert_eq!(password, "chalk-asmith-2009");
    }

    #[test]
    fn error_on_missing_demographics() {
        let gen = PasswordGenerator::new("{lastName}{birthYear}", &[]);
        let user = sample_user();
        let err = gen.generate_for_user(&user, None).unwrap_err();
        assert!(err.to_string().contains("birthYear"));
    }

    #[test]
    fn error_on_missing_birth_date() {
        let gen = PasswordGenerator::new("{birthYear}", &[]);
        let user = sample_user();
        let mut demo = sample_demographics();
        demo.birth_date = None;
        let err = gen.generate_for_user(&user, Some(&demo)).unwrap_err();
        assert!(err.to_string().contains("birth_date"));
    }

    #[test]
    fn error_on_missing_identifier() {
        let gen = PasswordGenerator::new("{identifier}", &[]);
        let mut user = sample_user();
        user.identifier = None;
        let err = gen.generate_for_user(&user, None).unwrap_err();
        assert!(err.to_string().contains("identifier"));
    }

    #[test]
    fn error_on_missing_email() {
        let gen = PasswordGenerator::new("{email}", &[]);
        let mut user = sample_user();
        user.email = None;
        let err = gen.generate_for_user(&user, None).unwrap_err();
        assert!(err.to_string().contains("email"));
    }

    #[test]
    fn error_on_missing_grade() {
        let gen = PasswordGenerator::new("{grade}", &[]);
        let mut user = sample_user();
        user.grades.clear();
        let err = gen.generate_for_user(&user, None).unwrap_err();
        assert!(err.to_string().contains("grade"));
    }

    #[test]
    fn error_on_unknown_placeholder() {
        let gen = PasswordGenerator::new("{unknown}", &[]);
        let user = sample_user();
        let err = gen.generate_for_user(&user, None).unwrap_err();
        assert!(err.to_string().contains("unknown"));
    }

    #[test]
    fn error_on_unclosed_placeholder() {
        let gen = PasswordGenerator::new("{lastName", &[]);
        let user = sample_user();
        let err = gen.generate_for_user(&user, None).unwrap_err();
        assert!(err.to_string().contains("unclosed"));
    }

    #[test]
    fn matches_role_student() {
        let roles: Vec<String> = vec!["student".into(), "teacher".into()];
        let gen = PasswordGenerator::new("{lastName}", &roles);
        let user = sample_user();
        assert!(gen.matches_role(&user));
    }

    #[test]
    fn matches_role_case_insensitive() {
        let roles: Vec<String> = vec!["Student".into()];
        let gen = PasswordGenerator::new("{lastName}", &roles);
        let user = sample_user();
        assert!(gen.matches_role(&user));
    }

    #[test]
    fn does_not_match_unmatched_role() {
        let roles: Vec<String> = vec!["teacher".into()];
        let gen = PasswordGenerator::new("{lastName}", &roles);
        let user = sample_user();
        assert!(!gen.matches_role(&user));
    }

    #[test]
    fn does_not_match_empty_roles() {
        let gen = PasswordGenerator::new("{lastName}", &[]);
        let user = sample_user();
        assert!(!gen.matches_role(&user));
    }

    #[test]
    fn matches_teacher_role() {
        let roles: Vec<String> = vec!["teacher".into()];
        let gen = PasswordGenerator::new("{lastName}", &roles);
        let mut user = sample_user();
        user.role = RoleType::Teacher;
        assert!(gen.matches_role(&user));
    }

    #[test]
    fn matches_administrator_role() {
        let roles: Vec<String> = vec!["administrator".into()];
        let gen = PasswordGenerator::new("{lastName}", &roles);
        let mut user = sample_user();
        user.role = RoleType::Administrator;
        assert!(gen.matches_role(&user));
    }

    #[test]
    fn generate_no_placeholders() {
        let gen = PasswordGenerator::new("static-password", &[]);
        let user = sample_user();
        let password = gen.generate_for_user(&user, None).unwrap();
        assert_eq!(password, "static-password");
    }

    #[test]
    fn generate_multiple_same_placeholder() {
        let gen = PasswordGenerator::new("{firstName}{firstName}", &[]);
        let user = sample_user();
        let password = gen.generate_for_user(&user, None).unwrap();
        assert_eq!(password, "AliceAlice");
    }

    #[test]
    fn every_listed_placeholder_resolves_and_nothing_else_does() {
        let user = sample_user();
        let demo = sample_demographics();
        for p in PLACEHOLDERS {
            let pattern = format!("{{{p}}}");
            let gen = PasswordGenerator::new(&pattern, &[]);
            assert!(
                gen.generate_for_user(&user, Some(&demo)).is_ok(),
                "{p} should resolve"
            );
        }
        let gen = PasswordGenerator::new("{random4}", &[]);
        assert!(gen.generate_for_user(&user, Some(&demo)).is_err());
    }

    #[test]
    fn a_set_password_is_only_overwritten_when_forced() {
        assert_eq!(ExistingPassword::of(None), ExistingPassword::None);
        assert_eq!(ExistingPassword::of(Some("")), ExistingPassword::Empty);
        assert_eq!(
            ExistingPassword::of(Some("$argon2id$x")),
            ExistingPassword::Set
        );
        assert!(needs_default_password(ExistingPassword::None, false));
        assert!(needs_default_password(ExistingPassword::Empty, false));
        assert!(!needs_default_password(ExistingPassword::Set, false));
        assert!(needs_default_password(ExistingPassword::Set, true));
    }

    #[test]
    fn an_empty_role_list_matches_every_role_never() {
        let gen = PasswordGenerator::new("{lastName}", &[]);
        for role in ROLES {
            assert!(!gen.matches(&role));
        }
    }

    /// The resolver and the distribution rule agree with the specs that model
    /// them (PasswordPatternResolution, DefaultPasswordDistribution).
    #[test]
    fn conforms_to_tla_password_specs() {
        use chalk_formal::Value;

        let resolution = chalk_formal::Spec::load("PasswordPatternResolution");
        resolution.assert_strings("CorePlaceholders", PLACEHOLDERS);

        let distribution = chalk_formal::Spec::load("DefaultPasswordDistribution");
        distribution.assert_strings("RoleNames", ROLES.iter().map(role_to_string));
        let none: [String; 0] = [];
        distribution.assert_value(
            "EmptyRoleListMatches",
            ROLES
                .iter()
                .any(|r| PasswordGenerator::new("x", &none).matches(r)),
        );
        let mut needs = std::collections::BTreeSet::new();
        for existing in ExistingPassword::ALL {
            for force in [false, true] {
                if needs_default_password(existing, force) {
                    needs.insert(Value::Tuple(vec![
                        Value::from(existing.as_str()),
                        Value::from(force),
                    ]));
                }
            }
        }
        distribution.assert_value("NeedsPassword", Value::Set(needs));
    }

    #[test]
    fn birth_date_zero_padded() {
        let gen = PasswordGenerator::new("{birthDate}", &[]);
        let user = sample_user();
        let mut demo = sample_demographics();
        demo.birth_date = Some(NaiveDate::from_ymd_opt(2010, 1, 5).unwrap());
        let password = gen.generate_for_user(&user, Some(&demo)).unwrap();
        assert_eq!(password, "0105");
    }
}
