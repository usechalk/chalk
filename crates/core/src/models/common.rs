use serde::{Deserialize, Serialize};

/// OneRoster status for any entity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Active,
    #[serde(rename = "tobedeleted")]
    ToBeDeleted,
}

/// User role type (OneRoster 1.1).
///
/// `Relative` is a OneRoster 1.1 role that was missing here, so a roster
/// naming one anywhere failed to decode as a whole. Chalk treats a relative
/// like a guardian or parent: no console access, and the staff / generic
/// placement every non-student, non-teacher role gets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RoleType {
    Administrator,
    Aide,
    Guardian,
    Parent,
    Proctor,
    Relative,
    Student,
    Teacher,
}

impl RoleType {
    /// Every role, in OneRoster's (alphabetical) order. The one list the
    /// database drivers, the password roles and the console derive theirs
    /// from.
    pub const ALL: [RoleType; 8] = [
        RoleType::Administrator,
        RoleType::Aide,
        RoleType::Guardian,
        RoleType::Parent,
        RoleType::Proctor,
        RoleType::Relative,
        RoleType::Student,
        RoleType::Teacher,
    ];

    /// The OneRoster wire / database name (the serde form).
    pub fn as_str(&self) -> &'static str {
        match self {
            RoleType::Administrator => "administrator",
            RoleType::Aide => "aide",
            RoleType::Guardian => "guardian",
            RoleType::Parent => "parent",
            RoleType::Proctor => "proctor",
            RoleType::Relative => "relative",
            RoleType::Student => "student",
            RoleType::Teacher => "teacher",
        }
    }

    /// The role named by its wire / database name.
    pub fn parse(s: &str) -> Option<RoleType> {
        RoleType::ALL.into_iter().find(|r| r.as_str() == s)
    }

    /// The human label the console shows.
    pub fn label(&self) -> &'static str {
        match self {
            RoleType::Administrator => "Administrator",
            RoleType::Aide => "Aide",
            RoleType::Guardian => "Guardian",
            RoleType::Parent => "Parent",
            RoleType::Proctor => "Proctor",
            RoleType::Relative => "Relative",
            RoleType::Student => "Student",
            RoleType::Teacher => "Teacher",
        }
    }
}

/// Organization type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum OrgType {
    Department,
    School,
    District,
    Local,
    State,
    National,
}

/// Class type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ClassType {
    Homeroom,
    Scheduled,
}

/// Academic session type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum SessionType {
    Term,
    GradingPeriod,
}

/// Enrollment role (subset of RoleType used in enrollments).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum EnrollmentRole {
    Administrator,
    Proctor,
    Student,
    Teacher,
}

/// Biological sex.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Sex {
    Male,
    Female,
}

/// A reference to another entity by sourcedId, type, and href.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GuidRef {
    #[serde(rename = "sourcedId")]
    pub sourced_id: String,
    #[serde(rename = "type")]
    pub ref_type: String,
    pub href: String,
}

/// Deserializers for the shapes OneRoster 1.1 REST JSON actually uses.
///
/// Chalk stores a reference as the bare sourcedId and writes it that way, but
/// the OneRoster 1.1 JSON binding sends every reference as a GUIDRef object
/// (`{"href": .., "sourcedId": .., "type": ..}`) and every boolean as the
/// string `"true"` / `"false"`. A model that only accepted Chalk's own shape
/// could not read a single page from PowerSchool, Infinite Campus or Skyward.
/// Each reader here accepts both shapes and yields the same value; writers
/// are unchanged.
pub mod wire {
    use serde::{de::Error, Deserialize, Deserializer};

    /// A reference as it appears on the wire.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RefWire {
        Id(String),
        GuidRef {
            #[serde(rename = "sourcedId")]
            sourced_id: String,
        },
    }

    impl RefWire {
        fn into_id(self) -> String {
            match self {
                Self::Id(id) | Self::GuidRef { sourced_id: id } => id,
            }
        }
    }

    /// A boolean as it appears on the wire.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolWire {
        Bool(bool),
        Text(String),
    }

    impl BoolWire {
        fn into_bool<E: Error>(self) -> Result<bool, E> {
            match self {
                Self::Bool(b) => Ok(b),
                Self::Text(t) if t.trim().eq_ignore_ascii_case("true") => Ok(true),
                Self::Text(t) if t.trim().eq_ignore_ascii_case("false") => Ok(false),
                Self::Text(t) => Err(E::custom(format!(
                    "expected a boolean or \"true\"/\"false\", got {t:?}"
                ))),
            }
        }
    }

    /// A required reference: `"id"` or `{"sourcedId": "id", ..}`.
    pub fn ref_id<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        RefWire::deserialize(d).map(RefWire::into_id)
    }

    /// An optional reference; `null` or absent (with `#[serde(default)]`) is `None`.
    pub fn opt_ref_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        Ok(Option::<RefWire>::deserialize(d)?.map(RefWire::into_id))
    }

    /// A list of references; `null` is an empty list.
    pub fn ref_ids<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
        Ok(Option::<Vec<RefWire>>::deserialize(d)?
            .unwrap_or_default()
            .into_iter()
            .map(RefWire::into_id)
            .collect())
    }

    /// A required boolean: `true` or `"true"` (any case), and likewise false.
    pub fn bool_value<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        BoolWire::deserialize(d)?.into_bool()
    }

    /// An optional boolean; `null`, absent and `""` are `None`.
    pub fn opt_bool<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
        match Option::<BoolWire>::deserialize(d)? {
            None => Ok(None),
            Some(BoolWire::Text(t)) if t.trim().is_empty() => Ok(None),
            Some(b) => b.into_bool().map(Some),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_serialization() {
        assert_eq!(
            serde_json::to_string(&Status::Active).unwrap(),
            "\"active\""
        );
        assert_eq!(
            serde_json::to_string(&Status::ToBeDeleted).unwrap(),
            "\"tobedeleted\""
        );
    }

    #[test]
    fn status_round_trip() {
        let values = [Status::Active, Status::ToBeDeleted];
        for v in &values {
            let json = serde_json::to_string(v).unwrap();
            let back: Status = serde_json::from_str(&json).unwrap();
            assert_eq!(&back, v);
        }
    }

    #[test]
    fn role_type_serialization() {
        assert_eq!(
            serde_json::to_string(&RoleType::Administrator).unwrap(),
            "\"administrator\""
        );
        assert_eq!(
            serde_json::to_string(&RoleType::Teacher).unwrap(),
            "\"teacher\""
        );
        assert_eq!(
            serde_json::to_string(&RoleType::Student).unwrap(),
            "\"student\""
        );
    }

    #[test]
    fn role_type_round_trip() {
        for v in &RoleType::ALL {
            let json = serde_json::to_string(v).unwrap();
            assert_eq!(
                json,
                format!("\"{}\"", v.as_str()),
                "as_str is the serde form"
            );
            let back: RoleType = serde_json::from_str(&json).unwrap();
            assert_eq!(&back, v);
            assert_eq!(RoleType::parse(v.as_str()).as_ref(), Some(v));
            assert!(!v.label().is_empty());
        }
        assert_eq!(RoleType::parse("Student"), None);
        assert_eq!(RoleType::parse("janitor"), None);
    }

    /// Regression: OneRoster 1.1's `relative` role did not exist here, so a
    /// roster that named one anywhere failed to decode as a whole.
    #[test]
    fn a_oneroster_relative_decodes() {
        let user: crate::models::user::User = serde_json::from_value(serde_json::json!({
            "sourcedId": "rel-1", "status": "active",
            "dateLastModified": "2024-01-01T00:00:00Z", "username": "aunt.may",
            "enabledUser": true, "givenName": "May", "familyName": "Parker",
            "role": "relative", "orgs": [], "agents": [], "grades": []
        }))
        .unwrap();
        assert_eq!(user.role, RoleType::Relative);
    }

    #[test]
    fn org_type_serialization() {
        assert_eq!(
            serde_json::to_string(&OrgType::District).unwrap(),
            "\"district\""
        );
        assert_eq!(
            serde_json::to_string(&OrgType::School).unwrap(),
            "\"school\""
        );
    }

    #[test]
    fn class_type_serialization() {
        assert_eq!(
            serde_json::to_string(&ClassType::Homeroom).unwrap(),
            "\"homeroom\""
        );
        assert_eq!(
            serde_json::to_string(&ClassType::Scheduled).unwrap(),
            "\"scheduled\""
        );
    }

    #[test]
    fn session_type_serialization() {
        assert_eq!(
            serde_json::to_string(&SessionType::Term).unwrap(),
            "\"term\""
        );
        assert_eq!(
            serde_json::to_string(&SessionType::GradingPeriod).unwrap(),
            "\"gradingPeriod\""
        );
    }

    #[test]
    fn enrollment_role_serialization() {
        assert_eq!(
            serde_json::to_string(&EnrollmentRole::Student).unwrap(),
            "\"student\""
        );
        assert_eq!(
            serde_json::to_string(&EnrollmentRole::Teacher).unwrap(),
            "\"teacher\""
        );
    }

    #[test]
    fn sex_serialization() {
        assert_eq!(serde_json::to_string(&Sex::Male).unwrap(), "\"male\"");
        assert_eq!(serde_json::to_string(&Sex::Female).unwrap(), "\"female\"");
    }

    #[test]
    fn guid_ref_round_trip() {
        let guid = GuidRef {
            sourced_id: "abc-123".to_string(),
            ref_type: "user".to_string(),
            href: "https://example.com/users/abc-123".to_string(),
        };
        let json = serde_json::to_string(&guid).unwrap();
        assert!(json.contains("\"sourcedId\""));
        assert!(json.contains("\"type\""));
        let back: GuidRef = serde_json::from_str(&json).unwrap();
        assert_eq!(back, guid);
    }

    // -- OneRoster wire shapes (RosterMapping) --

    use crate::connectors::{
        infinite_campus::{mapper::InfiniteCampusMapper, PROVIDER_NAME as IC},
        powerschool::{mapper::PowerSchoolMapper, PROVIDER_NAME as PS},
        skyward::{mapper::SkywardMapper, PROVIDER_NAME as SKY},
        RosterNormalizer, SyncPayload,
    };
    use crate::models::{enrollment::Enrollment, user::User};
    use chrono::TimeZone;

    const PROVIDERS: [&str; 3] = [PS, IC, SKY];

    fn user_json(enabled: serde_json::Value, orgs: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "sourcedId": "u1", "status": "active",
            "dateLastModified": "2025-01-15T12:00:00Z",
            "username": "jdoe", "enabledUser": enabled,
            "givenName": "Jo", "familyName": "Doe", "role": "student",
            "orgs": orgs
        })
    }

    fn guid(id: &str, kind: &str) -> serde_json::Value {
        serde_json::json!({"href": format!("https://sis/{kind}s/{id}"), "sourcedId": id, "type": kind})
    }

    /// Regression: OneRoster 1.1 JSON (what PowerSchool, Infinite Campus and
    /// Skyward actually send) uses GUIDRef objects and "true"/"false"
    /// strings; the models only accepted bare ids and JSON booleans, so no
    /// REST sync could deserialize a single page.
    #[test]
    fn models_read_oneroster_1_1_guidrefs_and_string_booleans() {
        let user: User = serde_json::from_value(user_json(
            serde_json::json!("true"),
            serde_json::json!([guid("org-1", "org")]),
        ))
        .unwrap();
        assert!(user.enabled_user);
        assert_eq!(user.orgs, vec!["org-1"]);

        let enrollment: Enrollment = serde_json::from_value(serde_json::json!({
            "sourcedId": "e1", "status": "active",
            "dateLastModified": "2025-01-15T12:00:00Z",
            "user": guid("u1", "user"), "class": guid("c1", "class"),
            "school": guid("s1", "org"), "role": "student", "primary": "false"
        }))
        .unwrap();
        assert_eq!(
            (
                enrollment.user.as_str(),
                enrollment.class.as_str(),
                enrollment.school.as_str()
            ),
            ("u1", "c1", "s1")
        );
        assert_eq!(enrollment.primary, Some(false));

        let class: crate::models::class::Class = serde_json::from_value(serde_json::json!({
            "sourcedId": "c1", "status": "active",
            "dateLastModified": "2025-01-15T12:00:00Z", "title": "Algebra",
            "classType": "scheduled", "course": guid("k1", "course"),
            "school": guid("s1", "org"), "terms": [guid("t1", "academicSession")]
        }))
        .unwrap();
        assert_eq!(
            (class.course.as_str(), class.terms.clone()),
            ("k1", vec!["t1".to_string()])
        );

        let org: crate::models::org::Org = serde_json::from_value(serde_json::json!({
            "sourcedId": "s1", "status": "active",
            "dateLastModified": "2025-01-15T12:00:00Z", "name": "School",
            "type": "school", "parent": guid("d1", "org"), "children": null
        }))
        .unwrap();
        assert_eq!(org.parent.as_deref(), Some("d1"));
        assert!(org.children.is_empty());

        let demo: crate::models::demographics::Demographics =
            serde_json::from_value(serde_json::json!({
                "sourcedId": "u1", "status": "active",
                "dateLastModified": "2025-01-15T12:00:00Z",
                "white": "true", "asian": "", "hispanicOrLatinoEthnicity": false
            }))
            .unwrap();
        assert_eq!(demo.white, Some(true));
        assert_eq!(demo.asian, None);
        assert_eq!(demo.hispanic_or_latino_ethnicity, Some(false));
    }

    #[test]
    fn a_boolean_that_is_neither_true_nor_false_is_refused() {
        let err = serde_json::from_value::<User>(user_json(
            serde_json::json!("yes"),
            serde_json::json!(["org-1"]),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("\"yes\""), "{err}");
    }

    #[test]
    fn chalk_shapes_still_round_trip_unchanged() {
        let user: User = serde_json::from_value(user_json(
            serde_json::json!(false),
            serde_json::json!(["o"]),
        ))
        .unwrap();
        let out = serde_json::to_value(&user).unwrap();
        assert_eq!(out["enabledUser"], serde_json::json!(false));
        assert_eq!(out["orgs"], serde_json::json!(["o"]));
    }

    fn mapping_user(id: &str, given: &str, role: RoleType, identifier: Option<&str>) -> User {
        User {
            sourced_id: id.to_string(),
            status: Status::Active,
            date_last_modified: chrono::Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            username: "u".to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: given.to_string(),
            family_name: String::new(),
            middle_name: None,
            role,
            identifier: identifier.map(str::to_string),
            email: None,
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec![],
            grades: vec![],
        }
    }

    fn normalize_with(provider: &str, users: Vec<User>) -> crate::error::Result<SyncPayload> {
        let raw = SyncPayload {
            users,
            ..Default::default()
        };
        match provider {
            PS => PowerSchoolMapper::normalize(raw),
            IC => InfiniteCampusMapper::normalize(raw),
            SKY => SkywardMapper::normalize(raw),
            other => panic!("unknown provider {other}"),
        }
    }

    #[test]
    fn conforms_to_tla_roster_mapping() {
        let spec = chalk_formal::Spec::load("RosterMapping");
        spec.assert_strings("Providers", PROVIDERS);
        // Exactly the roles the reader decodes, each from its wire name.
        spec.assert_strings(
            "DecodesRoles",
            RoleType::ALL.iter().map(|r| {
                let decoded: RoleType = serde_json::from_value(serde_json::json!(r.as_str()))
                    .expect("every role decodes from its wire name");
                assert_eq!(&decoded, r);
                r.as_str()
            }),
        );
        spec.assert_strings(
            "Statuses",
            [Status::Active, Status::ToBeDeleted].iter().map(|s| {
                serde_json::to_value(s)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string()
            }),
        );
        spec.assert_predicate(
            "DropsNamelessUsers",
            PROVIDERS,
            |p| *p,
            |p| {
                normalize_with(p, vec![mapping_user("u1", " ", RoleType::Student, None)])
                    .unwrap()
                    .users
                    .is_empty()
            },
        );
        spec.assert_predicate(
            "SanitizesIds",
            PROVIDERS,
            |p| *p,
            |p| {
                normalize_with(p, vec![mapping_user("u:2", "Jo", RoleType::Student, None)])
                    .unwrap()
                    .users[0]
                    .sourced_id
                    == "u_2"
            },
        );
        spec.assert_predicate(
            "TeacherIdentifierFallback",
            PROVIDERS,
            |p| *p,
            |p| {
                ["absent", "empty"].iter().all(|form| {
                    let ident = (*form == "empty").then_some("");
                    let out =
                        normalize_with(p, vec![mapping_user("t1", "T", RoleType::Teacher, ident)])
                            .unwrap();
                    out.users[0].identifier.as_deref() == Some("t1")
                })
            },
        );

        // Wire shapes: each one fed to the real readers.
        let ref_forms = [
            ("id", serde_json::json!(["org-1"])),
            ("guidRef", serde_json::json!([guid("org-1", "org")])),
        ];
        spec.assert_predicate(
            "DecodesRefForms",
            ref_forms.clone(),
            |(n, _)| *n,
            |(_, v)| {
                serde_json::from_value::<User>(user_json(serde_json::json!(true), v.clone()))
                    .is_ok_and(|u| u.orgs == vec!["org-1"])
            },
        );
        let bool_forms = [
            ("bool", serde_json::json!(true)),
            ("string", serde_json::json!("TRUE")),
        ];
        spec.assert_predicate(
            "DecodesBoolForms",
            bool_forms.clone(),
            |(n, _)| *n,
            |(_, v)| {
                serde_json::from_value::<User>(user_json(v.clone(), serde_json::json!(["o"])))
                    .is_ok_and(|u| u.enabled_user)
            },
        );
        spec.assert_strings("SentRefForms", ref_forms.iter().map(|(n, _)| *n));
        spec.assert_strings("SentBoolForms", bool_forms.iter().map(|(n, _)| *n));

        // The id rules on the spec's samples.
        for (raw, want) in spec.pairs("TrimSamples") {
            let out = normalize_with(PS, vec![mapping_user(&raw, "Jo", RoleType::Student, None)]);
            assert_eq!(
                out.unwrap().users[0].sourced_id,
                want,
                "trim rule on {raw:?}"
            );
        }
        for (raw, want) in spec.pairs("SanitizeSamples") {
            assert_eq!(
                InfiniteCampusMapper::sanitize_string(&raw),
                want,
                "sanitize on {raw:?}"
            );
        }
    }

    /// Regression (NoMerge): two distinct Infinite Campus sourcedIds that
    /// sanitize to one id used to be merged into a single record.
    #[test]
    fn infinite_campus_refuses_ids_that_sanitize_to_the_same_id() {
        let err = normalize_with(
            IC,
            vec![
                mapping_user("u:2", "A", RoleType::Student, None),
                mapping_user("u?2", "B", RoleType::Student, None),
            ],
        )
        .unwrap_err();
        assert!(err.to_string().contains("refusing to merge"), "{err}");
        // A whitespace-only difference is the same id, not a collision.
        let ok = normalize_with(
            IC,
            vec![
                mapping_user(" u1 ", "A", RoleType::Student, None),
                mapping_user("u1", "A", RoleType::Student, None),
            ],
        );
        assert!(ok.is_ok());
    }
}
