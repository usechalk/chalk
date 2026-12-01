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

/// The shapes OneRoster 1.1 REST JSON uses: readers for both, and the writer
/// Chalk's own OneRoster API serves with.
///
/// Chalk stores a reference as the bare sourcedId, and the models serialize
/// it that way, but the OneRoster 1.1 JSON binding sends every reference as a
/// GUIDRef object (`{"href": .., "sourcedId": .., "type": ..}`) and every
/// boolean as the string `"true"` / `"false"`. A model that only accepted
/// Chalk's own shape could not read a single page from PowerSchool, Infinite
/// Campus or Skyward, so each reader here accepts both shapes and yields the
/// same value.
///
/// The models' `Serialize` is unchanged (webhooks, the CSV export and the
/// database all rely on it). The REST API writes through [`write`], which
/// turns that serde shape into the [`Format::Standard`] binding, or leaves it
/// as it is for [`Format::Legacy`].
pub mod wire {
    use serde::{de::Error, Deserialize, Deserializer, Serialize};
    use serde_json::Value;

    use super::GuidRef;
    use crate::models::{
        academic_session::AcademicSession, class::Class, course::Course,
        demographics::Demographics, enrollment::Enrollment, org::Org, user::User,
    };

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

    // ---- The writer --------------------------------------------------------

    /// The shape Chalk's OneRoster REST API writes (`[oneroster_api]`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Format {
        /// The OneRoster 1.1 JSON binding: every reference a GUIDRef object,
        /// every boolean the string `"true"` / `"false"`. The default.
        Standard,
        /// What Chalk served up to 1.47: the models' own serde shape, with
        /// references as bare sourcedIds and booleans as JSON booleans.
        /// Kept byte-for-byte for integrators built against it.
        Legacy,
    }

    impl Format {
        pub const ALL: [Format; 2] = [Format::Standard, Format::Legacy];

        /// The name the spec and the docs use.
        pub fn as_str(self) -> &'static str {
            match self {
                Format::Standard => "standard",
                Format::Legacy => "legacy",
            }
        }

        /// The format `[oneroster_api] legacy_format = <legacy>` selects.
        pub fn from_legacy_flag(legacy: bool) -> Format {
            if legacy {
                Format::Legacy
            } else {
                Format::Standard
            }
        }
    }

    /// A kind of OneRoster entity: its name (the GUIDRef `type`, and the
    /// envelope key of a single read) and its collection (the REST path
    /// segment, and the envelope key of a list).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Kind {
        pub name: &'static str,
        pub collection: &'static str,
    }

    pub const ORG: Kind = Kind {
        name: "org",
        collection: "orgs",
    };
    pub const ACADEMIC_SESSION: Kind = Kind {
        name: "academicSession",
        collection: "academicSessions",
    };
    pub const COURSE: Kind = Kind {
        name: "course",
        collection: "courses",
    };
    pub const CLASS: Kind = Kind {
        name: "class",
        collection: "classes",
    };
    pub const USER: Kind = Kind {
        name: "user",
        collection: "users",
    };
    pub const ENROLLMENT: Kind = Kind {
        name: "enrollment",
        collection: "enrollments",
    };
    pub const DEMOGRAPHICS: Kind = Kind {
        name: "demographics",
        collection: "demographics",
    };

    /// Every kind the REST API serves, in the order its router lists them.
    pub const KINDS: [Kind; 7] = [
        ORG,
        ACADEMIC_SESSION,
        USER,
        COURSE,
        CLASS,
        ENROLLMENT,
        DEMOGRAPHICS,
    ];

    /// A field of an entity that references another entity.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RefField {
        /// The JSON key.
        pub name: &'static str,
        /// What it references: the GUIDRef `type` and where its `href` points.
        pub target: Kind,
        /// A list of references (`orgs`, `terms`) rather than one.
        pub list: bool,
    }

    const fn one(name: &'static str, target: Kind) -> RefField {
        RefField {
            name,
            target,
            list: false,
        }
    }

    const fn list(name: &'static str, target: Kind) -> RefField {
        RefField {
            name,
            target,
            list: true,
        }
    }

    /// A OneRoster entity as the REST API writes it: which of its JSON
    /// fields are references and which are booleans. Every other field is
    /// already in the OneRoster 1.1 shape in the model's serde form.
    pub trait Entity: Serialize {
        const KIND: Kind;
        const REFS: &'static [RefField];
        const BOOLS: &'static [&'static str];
    }

    impl Entity for Org {
        const KIND: Kind = ORG;
        const REFS: &'static [RefField] = &[one("parent", ORG), list("children", ORG)];
        const BOOLS: &'static [&'static str] = &[];
    }

    impl Entity for AcademicSession {
        const KIND: Kind = ACADEMIC_SESSION;
        const REFS: &'static [RefField] = &[
            one("parent", ACADEMIC_SESSION),
            list("children", ACADEMIC_SESSION),
        ];
        const BOOLS: &'static [&'static str] = &[];
    }

    impl Entity for Course {
        const KIND: Kind = COURSE;
        const REFS: &'static [RefField] = &[one("schoolYear", ACADEMIC_SESSION), one("org", ORG)];
        const BOOLS: &'static [&'static str] = &[];
    }

    impl Entity for Class {
        const KIND: Kind = CLASS;
        const REFS: &'static [RefField] = &[
            one("course", COURSE),
            one("school", ORG),
            list("terms", ACADEMIC_SESSION),
        ];
        const BOOLS: &'static [&'static str] = &[];
    }

    impl Entity for User {
        const KIND: Kind = USER;
        const REFS: &'static [RefField] = &[list("agents", USER), list("orgs", ORG)];
        const BOOLS: &'static [&'static str] = &["enabledUser"];
    }

    impl Entity for Enrollment {
        const KIND: Kind = ENROLLMENT;
        const REFS: &'static [RefField] =
            &[one("user", USER), one("class", CLASS), one("school", ORG)];
        const BOOLS: &'static [&'static str] = &["primary"];
    }

    impl Entity for Demographics {
        const KIND: Kind = DEMOGRAPHICS;
        const REFS: &'static [RefField] = &[];
        const BOOLS: &'static [&'static str] = &[
            "americanIndianOrAlaskaNative",
            "asian",
            "blackOrAfricanAmerican",
            "nativeHawaiianOrOtherPacificIslander",
            "white",
            "demographicRaceTwoOrMoreRaces",
            "hispanicOrLatinoEthnicity",
        ];
    }

    /// The GUIDRef for entity `id` of kind `target`. `api_base` is the URL
    /// the REST API is served under (`https://chalk.example/api/oneroster/v1p1`),
    /// so `href` is the URL that reads the referenced entity. The id is
    /// percent-encoded: a sourcedId may hold `/`, `?` or a space.
    pub fn guid_ref(target: Kind, id: &str, api_base: &str) -> GuidRef {
        GuidRef {
            href: format!(
                "{api_base}/{}/{}",
                target.collection,
                urlencoding::encode(id)
            ),
            sourced_id: id.to_string(),
            ref_type: target.name.to_string(),
        }
    }

    /// `item` as the REST API serves it in `format`.
    pub fn write<E: Entity>(item: &E, format: Format, api_base: &str) -> Value {
        // The models are plain data; serializing one cannot fail.
        let mut value = serde_json::to_value(item).unwrap_or(Value::Null);
        if format == Format::Standard {
            standardize::<E>(&mut value, api_base);
        }
        value
    }

    /// Rewrite an entity's serde (legacy) JSON as the OneRoster 1.1 binding,
    /// in place: each reference becomes a GUIDRef, each boolean the string
    /// `"true"` / `"false"`. A field the value does not carry (absent, null,
    /// or removed by a token scope's redaction) is left alone, so this runs
    /// equally well before or after redaction.
    pub fn standardize<E: Entity>(value: &mut Value, api_base: &str) {
        let Some(obj) = value.as_object_mut() else {
            return;
        };
        let guid = |id: &Value, target: Kind| match id {
            Value::String(id) => {
                serde_json::to_value(guid_ref(target, id, api_base)).unwrap_or(Value::Null)
            }
            other => other.clone(),
        };
        for field in E::REFS {
            let Some(v) = obj.get_mut(field.name) else {
                continue;
            };
            *v = match (&*v, field.list) {
                (Value::Array(ids), true) => {
                    Value::Array(ids.iter().map(|id| guid(id, field.target)).collect())
                }
                (single, false) => guid(single, field.target),
                (other, true) => other.clone(),
            };
        }
        for name in E::BOOLS {
            if let Some(v) = obj.get_mut(*name) {
                if let Some(b) = v.as_bool() {
                    *v = Value::String(b.to_string());
                }
            }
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

    // -- The writer (Chalk's OneRoster API) --

    use super::wire::{self, Entity, Format};
    use crate::models::{
        academic_session::AcademicSession, class::Class, course::Course,
        demographics::Demographics, org::Org,
    };
    use serde::de::DeserializeOwned;

    const API: &str = "https://chalk.example/api/oneroster/v1p1";

    fn at() -> chrono::DateTime<chrono::Utc> {
        chrono::Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap()
    }

    fn day(m: u32, d: u32) -> chrono::NaiveDate {
        chrono::NaiveDate::from_ymd_opt(2025, m, d).unwrap()
    }

    /// One of each served entity with every optional field set and every
    /// list non-empty, so each reference and boolean is on the wire.
    struct Samples {
        org: Org,
        session: AcademicSession,
        course: Course,
        class: Class,
        user: User,
        enrollment: Enrollment,
        demographics: Demographics,
    }

    fn samples() -> Samples {
        Samples {
            org: Org {
                sourced_id: "s1".into(),
                status: Status::Active,
                date_last_modified: at(),
                metadata: Some(serde_json::json!({"ncesId": "0601"})),
                name: "Springfield High".into(),
                org_type: OrgType::School,
                identifier: Some("SHS".into()),
                parent: Some("d1".into()),
                children: vec!["dept-1".into()],
            },
            session: AcademicSession {
                sourced_id: "t1".into(),
                status: Status::Active,
                date_last_modified: at(),
                metadata: None,
                title: "Fall".into(),
                start_date: day(8, 1),
                end_date: day(12, 20),
                session_type: SessionType::Term,
                parent: Some("y2025".into()),
                school_year: "2025".into(),
                children: vec!["gp1".into()],
            },
            course: Course {
                sourced_id: "k1".into(),
                status: Status::Active,
                date_last_modified: at(),
                metadata: None,
                title: "Algebra I".into(),
                school_year: Some("y2025".into()),
                course_code: Some("ALG1".into()),
                grades: vec!["09".into()],
                subjects: vec!["Mathematics".into()],
                org: "s1".into(),
            },
            class: Class {
                sourced_id: "c1".into(),
                status: Status::Active,
                date_last_modified: at(),
                metadata: None,
                title: "Algebra I - P1".into(),
                class_code: Some("ALG1-1".into()),
                class_type: ClassType::Scheduled,
                location: Some("Room 101".into()),
                grades: vec!["09".into()],
                subjects: vec!["Mathematics".into()],
                course: "k1".into(),
                school: "s1".into(),
                terms: vec!["t1".into()],
                periods: vec!["1".into()],
            },
            user: User {
                sourced_id: "u1".into(),
                status: Status::Active,
                date_last_modified: at(),
                metadata: None,
                username: "jdoe".into(),
                user_ids: vec![crate::models::user::UserIdentifier {
                    type_: "LDAP".into(),
                    identifier: "jdoe".into(),
                }],
                enabled_user: true,
                given_name: "Jo".into(),
                family_name: "Doe".into(),
                middle_name: Some("Q".into()),
                role: RoleType::Student,
                identifier: Some("1001".into()),
                email: Some("jdoe@example.com".into()),
                sms: Some("555-0100".into()),
                phone: Some("555-0101".into()),
                agents: vec!["p1".into()],
                orgs: vec!["s1".into()],
                grades: vec!["09".into()],
            },
            enrollment: Enrollment {
                sourced_id: "e1".into(),
                status: Status::Active,
                date_last_modified: at(),
                metadata: None,
                user: "u1".into(),
                class: "c1".into(),
                school: "s1".into(),
                role: EnrollmentRole::Student,
                primary: Some(false),
                begin_date: Some(day(8, 1)),
                end_date: Some(day(12, 20)),
            },
            demographics: Demographics {
                sourced_id: "u1".into(),
                status: Status::Active,
                date_last_modified: at(),
                metadata: None,
                birth_date: Some(chrono::NaiveDate::from_ymd_opt(2010, 5, 1).unwrap()),
                sex: Some(Sex::Female),
                american_indian_or_alaska_native: Some(false),
                asian: Some(true),
                black_or_african_american: Some(false),
                native_hawaiian_or_other_pacific_islander: Some(false),
                white: Some(true),
                demographic_race_two_or_more_races: Some(true),
                hispanic_or_latino_ethnicity: Some(false),
                country_of_birth_code: Some("US".into()),
                state_of_birth_abbreviation: Some("IL".into()),
                city_of_birth: Some("Springfield".into()),
                public_school_residence_status: Some("01652".into()),
            },
        }
    }

    /// Run `check` on every sample, whatever its type.
    macro_rules! each_sample {
        ($check:ident) => {{
            let s = samples();
            $check(&s.org);
            $check(&s.session);
            $check(&s.course);
            $check(&s.class);
            $check(&s.user);
            $check(&s.enrollment);
            $check(&s.demographics);
        }};
    }

    /// OutputReadsBack: what the API writes in either format, the readers
    /// turn back into the very same record.
    #[test]
    fn written_output_reads_back_in_both_formats() {
        fn check<E: Entity + DeserializeOwned + PartialEq + std::fmt::Debug>(item: &E) {
            for format in Format::ALL {
                let out = wire::write(item, format, API);
                let back: E = serde_json::from_value(out.clone()).unwrap_or_else(|e| {
                    panic!("{} {format:?} does not read back: {e}\n{out}", E::KIND.name)
                });
                assert_eq!(&back, item, "{} {format:?}", E::KIND.name);
            }
        }
        each_sample!(check);
    }

    /// LegacyUnchanged: the legacy format is the models' serde shape as a
    /// JSON value, untouched -- exactly what the API served up to 1.47.
    #[test]
    fn legacy_output_is_the_models_own_serde_shape() {
        fn check<E: Entity>(item: &E) {
            assert_eq!(
                wire::write(item, Format::Legacy, API),
                serde_json::to_value(item).unwrap(),
                "{}",
                E::KIND.name
            );
        }
        each_sample!(check);
    }

    /// The standard shape, pinned field by field on the two entities with
    /// the most references and booleans.
    #[test]
    fn standard_output_is_the_oneroster_1_1_binding() {
        let s = samples();
        let guid = |kind: &str, collection: &str, id: &str| {
            serde_json::json!({
                "href": format!("{API}/{collection}/{id}"),
                "sourcedId": id,
                "type": kind,
            })
        };
        assert_eq!(
            wire::write(&s.enrollment, Format::Standard, API),
            serde_json::json!({
                "sourcedId": "e1", "status": "active",
                "dateLastModified": "2025-01-15T12:00:00Z",
                "user": guid("user", "users", "u1"),
                "class": guid("class", "classes", "c1"),
                "school": guid("org", "orgs", "s1"),
                "role": "student", "primary": "false",
                "beginDate": "2025-08-01", "endDate": "2025-12-20",
            })
        );
        let user = wire::write(&s.user, Format::Standard, API);
        assert_eq!(user["enabledUser"], "true");
        assert_eq!(user["orgs"], serde_json::json!([guid("org", "orgs", "s1")]));
        assert_eq!(
            user["agents"],
            serde_json::json!([guid("user", "users", "p1")])
        );
        assert_eq!(
            user["userIds"],
            serde_json::json!([{"type": "LDAP", "identifier": "jdoe"}])
        );
        let class = wire::write(&s.class, Format::Standard, API);
        assert_eq!(class["course"], guid("course", "courses", "k1"));
        assert_eq!(
            class["terms"],
            serde_json::json!([guid("academicSession", "academicSessions", "t1")])
        );
        let course = wire::write(&s.course, Format::Standard, API);
        assert_eq!(
            course["schoolYear"],
            guid("academicSession", "academicSessions", "y2025")
        );
        let demo = wire::write(&s.demographics, Format::Standard, API);
        assert_eq!(demo["asian"], "true");
        assert_eq!(demo["hispanicOrLatinoEthnicity"], "false");
    }

    /// The writer's tables, derived from the readers: a field is written as
    /// a reference exactly when its reader accepts a GUIDRef there, and as a
    /// string boolean exactly when the model serializes a JSON boolean
    /// there. A reference field added to a model without its `REFS` entry
    /// fails here rather than leaking a bare id into the standard format.
    #[test]
    fn the_writer_tables_match_what_the_readers_take() {
        fn check<E: Entity + DeserializeOwned>(item: &E) {
            let legacy = serde_json::to_value(item).unwrap();
            let obj = legacy.as_object().unwrap();
            let guid = |id: &serde_json::Value| {
                let id = id.as_str()?;
                serde_json::to_value(wire::guid_ref(wire::ORG, id, API)).ok()
            };
            let mut refs = Vec::new();
            let mut bools = Vec::new();
            for (key, value) in obj {
                if value.is_boolean() {
                    bools.push(key.as_str());
                }
                let probe = match value {
                    serde_json::Value::String(_) => guid(value).map(|g| (g, false)),
                    serde_json::Value::Array(ids) if !ids.is_empty() => ids
                        .iter()
                        .map(guid)
                        .collect::<Option<Vec<_>>>()
                        .map(|g| (serde_json::Value::Array(g), true)),
                    _ => None,
                };
                let Some((guids, list)) = probe else { continue };
                let mut swapped = legacy.clone();
                swapped[key.as_str()] = guids;
                if serde_json::from_value::<E>(swapped).is_ok() {
                    refs.push((key.as_str(), list));
                }
            }
            let mut table: Vec<_> = E::REFS.iter().map(|r| (r.name, r.list)).collect();
            table.sort();
            refs.sort();
            assert_eq!(table, refs, "{} REFS", E::KIND.name);
            let mut table = E::BOOLS.to_vec();
            table.sort();
            bools.sort();
            assert_eq!(table, bools, "{} BOOLS", E::KIND.name);
        }
        each_sample!(check);
    }

    #[test]
    fn a_guid_ref_href_percent_encodes_the_id() {
        let r = wire::guid_ref(wire::USER, "a b/c?d", API);
        assert_eq!(r.href, format!("{API}/users/a%20b%2Fc%3Fd"));
        assert_eq!(r.sourced_id, "a b/c?d");
        assert_eq!(r.ref_type, "user");
        // No public URL: a root-relative href, like the Link header's.
        let r = wire::guid_ref(wire::ORG, "s1", "/api/oneroster/v1p1");
        assert_eq!(r.href, "/api/oneroster/v1p1/orgs/s1");
    }

    #[test]
    fn standardizing_skips_absent_and_redacted_fields() {
        let s = samples();
        let mut user = serde_json::to_value(&s.user).unwrap();
        user.as_object_mut().unwrap().remove("orgs");
        user["agents"] = serde_json::Value::Null;
        wire::standardize::<User>(&mut user, API);
        assert!(user.get("orgs").is_none());
        assert!(user["agents"].is_null());
        assert_eq!(user["enabledUser"], "true");
        // Not an object: untouched.
        let mut odd = serde_json::json!(["u1"]);
        wire::standardize::<User>(&mut odd, API);
        assert_eq!(odd, serde_json::json!(["u1"]));
    }

    #[test]
    fn the_legacy_flag_selects_the_format() {
        assert_eq!(Format::from_legacy_flag(false), Format::Standard);
        assert_eq!(Format::from_legacy_flag(true), Format::Legacy);
        assert_eq!(
            Format::ALL.map(Format::as_str),
            ["standard", "legacy"],
            "the names the spec and docs use"
        );
        let kinds: Vec<_> = wire::KINDS.iter().map(|k| k.collection).collect();
        assert_eq!(
            kinds,
            [
                "orgs",
                "academicSessions",
                "users",
                "courses",
                "classes",
                "enrollments",
                "demographics"
            ]
        );
    }

    /// The shape a written reference or boolean is in, by the names the
    /// specs use.
    fn ref_form(v: &serde_json::Value) -> &'static str {
        match v {
            serde_json::Value::String(_) => "id",
            serde_json::Value::Object(o) if o.contains_key("sourcedId") => "guidRef",
            other => panic!("not a reference: {other}"),
        }
    }

    fn bool_form(v: &serde_json::Value) -> &'static str {
        match v {
            serde_json::Value::Bool(_) => "bool",
            serde_json::Value::String(_) => "string",
            other => panic!("not a boolean: {other}"),
        }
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
        // What Chalk's own OneRoster API writes, in each format.
        let user = samples().user;
        spec.assert_mapping(
            "WritesRefForms",
            Format::ALL,
            |f| f.as_str(),
            |f| ref_form(&wire::write(&user, *f, API)["orgs"][0]),
        );
        spec.assert_mapping(
            "WritesBoolForms",
            Format::ALL,
            |f| f.as_str(),
            |f| bool_form(&wire::write(&user, *f, API)["enabledUser"]),
        );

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
