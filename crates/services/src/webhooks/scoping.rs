//! Webhook scoping engine for filtering entity changes.
//!
//! Applies [`WebhookScoping`] filters to a set of [`EntityChange`] records,
//! producing only the changes relevant to a given webhook endpoint.
//!
//! The filters exist to keep data from a third party, so every rule fails
//! closed: a change that cannot be shown to be inside the scope is left out.
//! Modelled in `formal/tla/WebhookScoping.tla`.

use super::models::{EntityChange, EntityType, WebhookScoping};

/// How an entity type is tied to an org, for the org filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgAssociation {
    /// This JSON field names the org: a string, or (for a user's `orgs`) an
    /// array of them.
    Field(&'static str),
    /// Not tied to any one org (academic sessions are district terms):
    /// passes an org filter.
    Agnostic,
    /// Belongs to an org the entity itself does not name. Demographics are
    /// per user and carry no org, so an org-scoped endpoint cannot be shown
    /// to be entitled to them — they used to pass, sending every student's
    /// birth date and ethnicity to an endpoint scoped to one school.
    Unknown,
}

/// How an entity type is tied to a role, for the role filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleAssociation {
    /// This JSON field holds the role.
    Field(&'static str),
    /// Has no role concept (orgs, terms, courses, classes): passes.
    Agnostic,
    /// Belongs to a person whose role the entity does not carry
    /// (demographics): a role-scoped endpoint does not get it.
    Unknown,
}

/// The org rule for each entity type.
pub fn org_association(entity_type: &EntityType) -> OrgAssociation {
    match entity_type {
        EntityType::User => OrgAssociation::Field("orgs"),
        EntityType::Class | EntityType::Enrollment => OrgAssociation::Field("school"),
        EntityType::Org => OrgAssociation::Field("sourcedId"),
        // A course names its owning org; it used to pass every org filter,
        // so a vendor scoped to one school received every school's catalog.
        EntityType::Course => OrgAssociation::Field("org"),
        EntityType::AcademicSession => OrgAssociation::Agnostic,
        EntityType::Demographics => OrgAssociation::Unknown,
    }
}

/// The role rule for each entity type.
pub fn role_association(entity_type: &EntityType) -> RoleAssociation {
    match entity_type {
        EntityType::User | EntityType::Enrollment => RoleAssociation::Field("role"),
        EntityType::Org | EntityType::AcademicSession | EntityType::Course | EntityType::Class => {
            RoleAssociation::Agnostic
        }
        EntityType::Demographics => RoleAssociation::Unknown,
    }
}

/// Apply scoping filters to a set of entity changes.
///
/// Returns a new `Vec` containing only the changes that pass all configured
/// filters. Empty filter fields are treated as "allow all".
///
/// Filters are applied in order:
/// 1. Entity type filter
/// 2. Org filter (see [`org_association`])
/// 3. Role filter (see [`role_association`])
/// 4. Field exclusions (see [`exclusion_target`])
pub fn apply_scoping(scoping: &WebhookScoping, changes: &[EntityChange]) -> Vec<EntityChange> {
    changes
        .iter()
        .filter(|c| matches_entity_type(scoping, c))
        .filter(|c| matches_org(scoping, c))
        .filter(|c| matches_role(scoping, c))
        .cloned()
        .map(|mut c| {
            apply_field_exclusions(scoping, &mut c);
            c
        })
        .collect()
}

/// Check if the change's entity type is in the allowed set.
/// Empty means all types are allowed.
fn matches_entity_type(scoping: &WebhookScoping, change: &EntityChange) -> bool {
    scoping.entity_types.is_empty() || scoping.entity_types.contains(&change.entity_type)
}

/// Whether `value` (a string, or an array of strings) names an allowed id.
fn names_one_of(value: Option<&serde_json::Value>, allowed: &[String]) -> bool {
    let allowed_str =
        |v: &serde_json::Value| v.as_str().is_some_and(|s| allowed.iter().any(|a| a == s));
    match value {
        Some(serde_json::Value::Array(items)) => items.iter().any(allowed_str),
        Some(v) => allowed_str(v),
        None => false,
    }
}

/// Check if the change is associated with an allowed org.
/// Empty means all orgs are allowed.
fn matches_org(scoping: &WebhookScoping, change: &EntityChange) -> bool {
    if scoping.org_sourced_ids.is_empty() {
        return true;
    }
    match org_association(&change.entity_type) {
        OrgAssociation::Field(field) => {
            names_one_of(change.entity.get(field), &scoping.org_sourced_ids)
                // An org with no sourcedId in its JSON is identified by the change.
                || (change.entity_type == EntityType::Org
                    && change.entity.get(field).is_none()
                    && scoping.org_sourced_ids.contains(&change.sourced_id))
        }
        OrgAssociation::Agnostic => true,
        OrgAssociation::Unknown => false,
    }
}

/// Check if the change matches the allowed roles.
/// Empty means all roles are allowed.
fn matches_role(scoping: &WebhookScoping, change: &EntityChange) -> bool {
    if scoping.roles.is_empty() {
        return true;
    }
    match role_association(&change.entity_type) {
        RoleAssociation::Field(field) => names_one_of(change.entity.get(field), &scoping.roles),
        RoleAssociation::Agnostic => true,
        RoleAssociation::Unknown => false,
    }
}

/// Which entities an exclusion path applies to, and the path within them.
///
/// `<entity_type>.<field path>` — e.g. `demographics.birthDate` or
/// `user.email` — targets that entity type only. Any other path applies to
/// every entity. The documented example `demographics.birthDate` used to be
/// read as "the `birthDate` key of a nested `demographics` object", which no
/// entity has, so the birth date it was written to remove was always sent.
pub fn exclusion_target(path: &str) -> (Option<EntityType>, &str) {
    match path.split_once('.') {
        Some((prefix, rest)) if !rest.is_empty() => match EntityType::parse(prefix) {
            Some(t) => (Some(t), rest),
            None => (None, path),
        },
        _ => (None, path),
    }
}

/// Remove excluded fields from the entity JSON.
///
/// Every path is also applied literally as a dot-path to every entity, the
/// original reading: removing more can never leak, and a payload that does
/// nest an object under a type-named key keeps working.
fn apply_field_exclusions(scoping: &WebhookScoping, change: &mut EntityChange) {
    for path in &scoping.excluded_fields {
        if let (Some(t), rest) = exclusion_target(path) {
            if t == change.entity_type {
                remove_field_by_path(&mut change.entity, rest);
            }
        }
        remove_field_by_path(&mut change.entity, path);
    }
}

/// Remove a field from a JSON value using dot-path notation.
///
/// Given path `"a.b.c"`, navigates into `value["a"]["b"]` and removes key `"c"`.
fn remove_field_by_path(value: &mut serde_json::Value, path: &str) {
    let parts: Vec<&str> = path.split('.').collect();
    let Some((last, parents)) = parts.split_last() else {
        return;
    };
    let mut current = value;
    for &part in parents {
        match current.get_mut(part) {
            Some(next) => current = next,
            None => return, // Path doesn't exist, nothing to remove
        }
    }
    if let Some(obj) = current.as_object_mut() {
        obj.remove(*last);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chalk_model::webhooks::models::ChangeAction;

    fn make_user_change(sourced_id: &str, role: &str, orgs: Vec<&str>) -> EntityChange {
        EntityChange {
            entity_type: EntityType::User,
            action: ChangeAction::Created,
            sourced_id: sourced_id.to_string(),
            entity: serde_json::json!({
                "sourcedId": sourced_id,
                "role": role,
                "orgs": orgs,
                "givenName": "Test",
                "familyName": "User",
            }),
        }
    }

    fn make_enrollment_change(sourced_id: &str, role: &str, school: &str) -> EntityChange {
        EntityChange {
            entity_type: EntityType::Enrollment,
            action: ChangeAction::Created,
            sourced_id: sourced_id.to_string(),
            entity: serde_json::json!({
                "sourcedId": sourced_id,
                "role": role,
                "school": school,
                "user": "user-1",
                "class": "class-1",
            }),
        }
    }

    fn make_class_change(sourced_id: &str, school: &str) -> EntityChange {
        EntityChange {
            entity_type: EntityType::Class,
            action: ChangeAction::Updated,
            sourced_id: sourced_id.to_string(),
            entity: serde_json::json!({
                "sourcedId": sourced_id,
                "school": school,
                "title": "Math 101",
            }),
        }
    }

    fn make_org_change(sourced_id: &str) -> EntityChange {
        EntityChange {
            entity_type: EntityType::Org,
            action: ChangeAction::Created,
            sourced_id: sourced_id.to_string(),
            entity: serde_json::json!({
                "sourcedId": sourced_id,
                "name": "Test Org",
            }),
        }
    }

    fn make_course_change(sourced_id: &str) -> EntityChange {
        make_course_change_in(sourced_id, "org-1")
    }

    fn make_course_change_in(sourced_id: &str, org: &str) -> EntityChange {
        EntityChange {
            entity_type: EntityType::Course,
            action: ChangeAction::Created,
            sourced_id: sourced_id.to_string(),
            entity: serde_json::json!({
                "sourcedId": sourced_id,
                "title": "Algebra I",
                "org": org,
            }),
        }
    }

    fn make_demographics_change(sourced_id: &str) -> EntityChange {
        EntityChange {
            entity_type: EntityType::Demographics,
            action: ChangeAction::Updated,
            sourced_id: sourced_id.to_string(),
            entity: serde_json::json!({
                "sourcedId": sourced_id,
                "birthDate": "2010-05-15",
                "sex": "female",
            }),
        }
    }

    fn make_session_change(sourced_id: &str) -> EntityChange {
        EntityChange {
            entity_type: EntityType::AcademicSession,
            action: ChangeAction::Created,
            sourced_id: sourced_id.to_string(),
            entity: serde_json::json!({"sourcedId": sourced_id, "title": "Fall"}),
        }
    }

    // --- Entity type filtering ---

    #[test]
    fn empty_scoping_passes_everything_through() {
        let scoping = WebhookScoping::default();
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_enrollment_change("e1", "student", "org-1"),
            make_class_change("c1", "org-1"),
            make_org_change("org-1"),
            make_course_change("crs-1"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 5);
    }

    #[test]
    fn entity_type_filter_includes_only_specified_types() {
        let scoping = WebhookScoping {
            entity_types: vec![EntityType::User, EntityType::Enrollment],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_enrollment_change("e1", "student", "org-1"),
            make_class_change("c1", "org-1"),
            make_org_change("org-1"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 2);
        assert!(result
            .iter()
            .all(|c| c.entity_type == EntityType::User || c.entity_type == EntityType::Enrollment));
    }

    #[test]
    fn entity_type_filter_excludes_all_when_no_match() {
        let scoping = WebhookScoping {
            entity_types: vec![EntityType::Demographics],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_class_change("c1", "org-1"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert!(result.is_empty());
    }

    // --- Role filtering ---

    #[test]
    fn role_filter_includes_matching_users() {
        let scoping = WebhookScoping {
            roles: vec!["student".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_user_change("u2", "teacher", vec!["org-1"]),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "u1");
    }

    #[test]
    fn role_filter_includes_matching_enrollments() {
        let scoping = WebhookScoping {
            roles: vec!["teacher".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_enrollment_change("e1", "student", "org-1"),
            make_enrollment_change("e2", "teacher", "org-1"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "e2");
    }

    #[test]
    fn role_filter_does_not_affect_non_role_entities() {
        let scoping = WebhookScoping {
            roles: vec!["student".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_class_change("c1", "org-1"),
            make_org_change("org-1"),
            make_course_change("crs-1"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn role_filter_multiple_roles() {
        let scoping = WebhookScoping {
            roles: vec!["student".to_string(), "teacher".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_user_change("u2", "teacher", vec!["org-1"]),
            make_user_change("u3", "administrator", vec!["org-1"]),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 2);
    }

    // --- Org filtering ---

    #[test]
    fn org_filter_includes_matching_user_orgs() {
        let scoping = WebhookScoping {
            org_sourced_ids: vec!["org-1".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_user_change("u2", "student", vec!["org-2"]),
            make_user_change("u3", "student", vec!["org-1", "org-2"]),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].sourced_id, "u1");
        assert_eq!(result[1].sourced_id, "u3");
    }

    #[test]
    fn org_filter_includes_matching_class_school() {
        let scoping = WebhookScoping {
            org_sourced_ids: vec!["org-1".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_class_change("c1", "org-1"),
            make_class_change("c2", "org-2"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "c1");
    }

    #[test]
    fn org_filter_includes_matching_enrollment_school() {
        let scoping = WebhookScoping {
            org_sourced_ids: vec!["org-1".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_enrollment_change("e1", "student", "org-1"),
            make_enrollment_change("e2", "student", "org-2"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "e1");
    }

    #[test]
    fn org_filter_matches_org_entity_by_sourced_id() {
        let scoping = WebhookScoping {
            org_sourced_ids: vec!["org-1".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![make_org_change("org-1"), make_org_change("org-2")];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "org-1");
    }

    #[test]
    fn org_filter_passes_academic_sessions() {
        let scoping = WebhookScoping {
            org_sourced_ids: vec!["org-1".to_string()],
            ..WebhookScoping::default()
        };
        let result = apply_scoping(&scoping, &[make_session_change("fall")]);
        assert_eq!(result.len(), 1, "terms are district-wide, not one org's");
    }

    /// Courses name their owning org, and used to pass every org filter, so
    /// an endpoint scoped to one school got every school's catalog.
    #[test]
    fn org_filter_scopes_courses_by_their_org() {
        let scoping = WebhookScoping {
            org_sourced_ids: vec!["org-1".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_course_change_in("crs-1", "org-1"),
            make_course_change_in("crs-2", "org-2"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "crs-1");
    }

    /// Demographics carry no org and no role, and used to pass both filters:
    /// every student's birth date and sex went to an endpoint scoped to one
    /// school, or to teachers only.
    #[test]
    fn demographics_never_reach_an_org_or_role_scoped_endpoint() {
        let changes = vec![make_demographics_change("u-9")];
        let by_org = WebhookScoping {
            org_sourced_ids: vec!["org-1".to_string()],
            ..WebhookScoping::default()
        };
        assert!(apply_scoping(&by_org, &changes).is_empty());
        let by_role = WebhookScoping {
            roles: vec!["teacher".to_string()],
            ..WebhookScoping::default()
        };
        assert!(apply_scoping(&by_role, &changes).is_empty());
        assert_eq!(
            apply_scoping(&WebhookScoping::default(), &changes).len(),
            1,
            "an unscoped endpoint still gets them"
        );
    }

    /// The documented example `demographics.birthDate` used to look for a
    /// nested `demographics` object that no entity has, so the birth date
    /// it names was always sent.
    #[test]
    fn a_type_prefixed_exclusion_strips_that_type_only() {
        let scoping = WebhookScoping {
            excluded_fields: vec![
                "demographics.birthDate".to_string(),
                "user.familyName".to_string(),
            ],
            ..WebhookScoping::default()
        };
        let mut user = make_user_change("u1", "student", vec!["org-1"]);
        user.entity["birthDate"] = serde_json::json!("2010-01-01");
        let result = apply_scoping(&scoping, &[make_demographics_change("u1"), user]);
        assert!(result[0].entity.get("birthDate").is_none());
        assert!(result[0].entity.get("sex").is_some());
        assert!(result[1].entity.get("familyName").is_none());
        assert!(
            result[1].entity.get("birthDate").is_some(),
            "a demographics-only exclusion leaves other types alone"
        );
    }

    #[test]
    fn exclusion_targets_parse_type_prefixes() {
        assert_eq!(
            exclusion_target("demographics.birthDate"),
            (Some(EntityType::Demographics), "birthDate")
        );
        assert_eq!(
            exclusion_target("academic_session.title"),
            (Some(EntityType::AcademicSession), "title")
        );
        assert_eq!(exclusion_target("email"), (None, "email"));
        assert_eq!(
            exclusion_target("metadata.custom"),
            (None, "metadata.custom")
        );
        assert_eq!(exclusion_target("user."), (None, "user."));
    }

    #[test]
    fn conforms_to_tla_webhook_scoping() {
        let spec = chalk_formal::Spec::load("WebhookScoping");
        spec.assert_strings("EntityTypes", EntityType::ALL.iter().map(|t| t.as_str()));
        let org_fields: Vec<EntityType> = EntityType::ALL
            .into_iter()
            .filter(|t| matches!(org_association(t), OrgAssociation::Field(_)))
            .collect();
        spec.assert_mapping(
            "OrgFields",
            org_fields,
            |t| t.as_str(),
            |t| match org_association(t) {
                OrgAssociation::Field(f) => f,
                _ => unreachable!(),
            },
        );
        spec.assert_predicate(
            "OrgAgnostic",
            EntityType::ALL,
            |t| t.as_str(),
            |t| org_association(t) == OrgAssociation::Agnostic,
        );
        spec.assert_predicate(
            "OrgUnknown",
            EntityType::ALL,
            |t| t.as_str(),
            |t| org_association(t) == OrgAssociation::Unknown,
        );
        let role_fields: Vec<EntityType> = EntityType::ALL
            .into_iter()
            .filter(|t| matches!(role_association(t), RoleAssociation::Field(_)))
            .collect();
        spec.assert_mapping(
            "RoleFields",
            role_fields,
            |t| t.as_str(),
            |t| match role_association(t) {
                RoleAssociation::Field(f) => f,
                _ => unreachable!(),
            },
        );
        spec.assert_predicate(
            "RoleAgnostic",
            EntityType::ALL,
            |t| t.as_str(),
            |t| role_association(t) == RoleAssociation::Agnostic,
        );
        spec.assert_predicate(
            "RoleUnknown",
            EntityType::ALL,
            |t| t.as_str(),
            |t| role_association(t) == RoleAssociation::Unknown,
        );
        // Each type is named by its serde spelling, which is what a TOML
        // `entity_types` entry and an exclusion prefix are matched against.
        for t in EntityType::ALL {
            assert_eq!(serde_json::to_value(&t).unwrap(), t.as_str());
            assert_eq!(EntityType::parse(t.as_str()), Some(t));
        }
    }

    // --- Field exclusions ---

    #[test]
    fn field_exclusion_removes_top_level_field() {
        let scoping = WebhookScoping {
            excluded_fields: vec!["givenName".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![make_user_change("u1", "student", vec!["org-1"])];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert!(result[0].entity.get("givenName").is_none());
        // Other fields should still be present
        assert!(result[0].entity.get("familyName").is_some());
    }

    #[test]
    fn field_exclusion_removes_nested_field() {
        let scoping = WebhookScoping {
            excluded_fields: vec!["demographics.birthDate".to_string()],
            ..WebhookScoping::default()
        };
        let change = EntityChange {
            entity_type: EntityType::User,
            action: ChangeAction::Created,
            sourced_id: "u1".to_string(),
            entity: serde_json::json!({
                "sourcedId": "u1",
                "demographics": {
                    "birthDate": "2005-01-15",
                    "sex": "male"
                }
            }),
        };
        let result = apply_scoping(&scoping, &[change]);
        assert_eq!(result.len(), 1);
        let demo = result[0].entity.get("demographics").unwrap();
        assert!(demo.get("birthDate").is_none());
        assert!(demo.get("sex").is_some());
    }

    #[test]
    fn field_exclusion_ignores_nonexistent_path() {
        let scoping = WebhookScoping {
            excluded_fields: vec!["nonexistent.field".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![make_user_change("u1", "student", vec!["org-1"])];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        // Original entity should be unchanged
        assert_eq!(result[0].entity.get("givenName").unwrap(), "Test");
    }

    #[test]
    fn field_exclusion_multiple_fields() {
        let scoping = WebhookScoping {
            excluded_fields: vec!["givenName".to_string(), "familyName".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![make_user_change("u1", "student", vec!["org-1"])];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert!(result[0].entity.get("givenName").is_none());
        assert!(result[0].entity.get("familyName").is_none());
        assert!(result[0].entity.get("role").is_some());
    }

    // --- Combined filters ---

    #[test]
    fn combined_entity_type_and_role_filter() {
        let scoping = WebhookScoping {
            entity_types: vec![EntityType::User],
            roles: vec!["student".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_user_change("u2", "teacher", vec!["org-1"]),
            make_enrollment_change("e1", "student", "org-1"),
            make_class_change("c1", "org-1"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "u1");
    }

    #[test]
    fn combined_org_and_role_filter() {
        let scoping = WebhookScoping {
            org_sourced_ids: vec!["org-1".to_string()],
            roles: vec!["student".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_user_change("u2", "student", vec!["org-2"]),
            make_user_change("u3", "teacher", vec!["org-1"]),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "u1");
    }

    #[test]
    fn all_filters_combined() {
        let scoping = WebhookScoping {
            entity_types: vec![EntityType::User],
            org_sourced_ids: vec!["org-1".to_string()],
            roles: vec!["student".to_string()],
            excluded_fields: vec!["givenName".to_string()],
        };
        let changes = vec![
            make_user_change("u1", "student", vec!["org-1"]),
            make_user_change("u2", "teacher", vec!["org-1"]),
            make_user_change("u3", "student", vec!["org-2"]),
            make_class_change("c1", "org-1"),
        ];
        let result = apply_scoping(&scoping, &changes);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].sourced_id, "u1");
        assert!(result[0].entity.get("givenName").is_none());
    }

    #[test]
    fn empty_changes_returns_empty() {
        let scoping = WebhookScoping {
            entity_types: vec![EntityType::User],
            ..WebhookScoping::default()
        };
        let result = apply_scoping(&scoping, &[]);
        assert!(result.is_empty());
    }

    #[test]
    fn does_not_mutate_original_changes() {
        let scoping = WebhookScoping {
            excluded_fields: vec!["givenName".to_string()],
            ..WebhookScoping::default()
        };
        let changes = vec![make_user_change("u1", "student", vec!["org-1"])];
        let _result = apply_scoping(&scoping, &changes);
        // Original should still have the field
        assert!(changes[0].entity.get("givenName").is_some());
    }
}
