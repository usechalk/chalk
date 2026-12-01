//! Organizational Unit management for Google Workspace.
//!
//! `formal/tla/GoogleOuPlacement.tla` models this module: path resolution
//! (its `ResolveExamples` table is checked against [`resolve_ou_path`]) and
//! the root-first walk [`ensure_ou_path`] performs.

use std::collections::HashSet;

use chalk_model::error::Result;

use crate::client::GoogleAdminClient;
use crate::models::GoogleOrgUnit;

/// What a `/` inside a substituted school or grade value becomes, so a
/// school called "K-8 / Middle" is one OU rather than two nested ones.
pub const SLASH_REPLACEMENT: &str = "-";

/// Resolve an OU path template by replacing `{school}` and `{grade}`
/// placeholders, then canonicalise it (see [`canonical_ou_path`]).
///
/// A user with no grade under `/Students/{school}/{grade}` used to resolve
/// to `/Students/Lincoln HS/`, whose trailing slash made the sync try to
/// create an OU with an empty name and fail the run.
pub fn resolve_ou_path(template: &str, school_name: &str, grade: &str) -> String {
    let school = school_name.replace('/', SLASH_REPLACEMENT);
    let grade = grade.replace('/', SLASH_REPLACEMENT);
    canonical_ou_path(
        &template
            .replace("{school}", &school)
            .replace("{grade}", &grade),
    )
}

/// The non-empty, trimmed segments of an OU path.
pub fn ou_segments(path: &str) -> Vec<&str> {
    path.split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// `/A/B` form: a leading slash, no empty segments, no trailing slash. The
/// root is `/`.
pub fn canonical_ou_path(path: &str) -> String {
    format!("/{}", ou_segments(path).join("/"))
}

/// Every OU on the way to `path`, root-first: `/A/B/C` gives `/A`, `/A/B`,
/// `/A/B/C`. The root itself always exists and is not included.
pub fn ou_path_chain(path: &str) -> Vec<String> {
    let segments = ou_segments(path);
    (1..=segments.len())
        .map(|n| format!("/{}", segments[..n].join("/")))
        .collect()
}

/// Make sure `ou_path` and every OU above it exist, creating the missing
/// ones parent-first. `known` is the run's view of the tree (seeded from one
/// listing and updated as this creates OUs). Returns how many OUs this call
/// created.
///
/// Google refuses to create an OU whose parent does not exist, and refuses
/// to create one that already does. Creating only the leaf failed the run
/// for the first student of every new school; failing on a refusal broke it
/// whenever an administrator had added the OU after the run's listing. A
/// refused create is therefore checked against a fresh listing: if the OU is
/// there now, the walk carries on; otherwise the refusal is the error.
pub async fn ensure_ou_path(
    client: &GoogleAdminClient,
    ou_path: &str,
    known: &mut HashSet<String>,
) -> Result<i64> {
    let mut created = 0;
    for path in ou_path_chain(ou_path) {
        if known.contains(&path) {
            continue;
        }
        let (parent, name) = split_ou_path(&path);
        let ou = GoogleOrgUnit {
            name: name.to_string(),
            org_unit_path: path.clone(),
            parent_org_unit_path: Some(parent.to_string()),
            org_unit_id: None,
        };
        match client.create_org_unit(&ou).await {
            Ok(_) => {
                created += 1;
                known.insert(path);
            }
            Err(refused) => {
                let Ok(listed) = client.list_org_units().await else {
                    return Err(refused);
                };
                known.extend(listed.into_iter().map(|o| o.org_unit_path));
                if !known.contains(&path) {
                    return Err(refused);
                }
            }
        }
    }
    Ok(created)
}

/// Split an OU path into (parent, name).
/// e.g. "/Students/HS/09" -> ("/Students/HS", "09")
fn split_ou_path(ou_path: &str) -> (&str, &str) {
    match ou_path.rfind('/') {
        Some(0) => ("/", &ou_path[1..]),
        Some(idx) => (&ou_path[..idx], &ou_path[idx + 1..]),
        None => ("/", ou_path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backoff::{RateLimiter, RetryPolicy};
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const OUS: &str = "/admin/directory/v1/customer/C123/orgunits";

    fn client(server: &MockServer) -> GoogleAdminClient {
        GoogleAdminClient::new("token", "C123")
            .with_base_url(&server.uri())
            .with_retry_policy(RetryPolicy::test_fast())
            .with_rate_limiter(RateLimiter::unlimited())
    }

    fn known(paths: &[&str]) -> HashSet<String> {
        paths.iter().map(|p| (*p).to_string()).collect()
    }

    #[test]
    fn resolve_template_with_school_and_grade() {
        let result = resolve_ou_path("/Students/{school}/{grade}", "Lincoln HS", "09");
        assert_eq!(result, "/Students/Lincoln HS/09");
    }

    #[test]
    fn resolve_template_school_only() {
        let result = resolve_ou_path("/Teachers/{school}", "Lincoln HS", "");
        assert_eq!(result, "/Teachers/Lincoln HS");
    }

    #[test]
    fn resolve_template_no_placeholders() {
        let result = resolve_ou_path("/Staff", "Lincoln HS", "09");
        assert_eq!(result, "/Staff");
    }

    #[test]
    fn resolve_template_multiple_occurrences() {
        let result = resolve_ou_path("/{school}/{school}", "Test", "09");
        assert_eq!(result, "/Test/Test");
    }

    /// Regression: a missing grade left a trailing slash, and the sync then
    /// tried to create an OU named "".
    #[test]
    fn a_missing_grade_does_not_leave_an_empty_segment() {
        assert_eq!(
            resolve_ou_path("/Students/{school}/{grade}", "Lincoln HS", ""),
            "/Students/Lincoln HS"
        );
        assert_eq!(
            resolve_ou_path("/Students/{grade}/{school}", "Lincoln HS", ""),
            "/Students/Lincoln HS"
        );
    }

    #[test]
    fn a_slash_in_a_school_name_cannot_add_a_level() {
        assert_eq!(
            resolve_ou_path("/Staff/{school}", "K-8 / Middle", ""),
            "/Staff/K-8 - Middle"
        );
    }

    #[test]
    fn canonical_paths() {
        assert_eq!(canonical_ou_path("Students//HS/"), "/Students/HS");
        assert_eq!(canonical_ou_path("/"), "/");
        assert_eq!(canonical_ou_path(""), "/");
        assert_eq!(canonical_ou_path(" /A / B "), "/A/B");
    }

    #[test]
    fn the_chain_is_root_first_and_excludes_the_root() {
        assert_eq!(
            ou_path_chain("/Students/HS/09"),
            vec!["/Students", "/Students/HS", "/Students/HS/09"]
        );
        assert!(ou_path_chain("/").is_empty());
    }

    #[test]
    fn split_ou_path_deep() {
        let (parent, name) = split_ou_path("/Students/HS/09");
        assert_eq!(parent, "/Students/HS");
        assert_eq!(name, "09");
    }

    #[test]
    fn split_ou_path_top_level() {
        let (parent, name) = split_ou_path("/Students");
        assert_eq!(parent, "/");
        assert_eq!(name, "Students");
    }

    #[test]
    fn split_ou_path_no_slash() {
        let (parent, name) = split_ou_path("Students");
        assert_eq!(parent, "/");
        assert_eq!(name, "Students");
    }

    #[tokio::test]
    async fn an_existing_path_makes_no_api_call() {
        // Unreachable on purpose: any request would fail the test.
        let client = GoogleAdminClient::new("token", "C123").with_base_url("http://localhost:1");
        let mut known = known(&["/Students", "/Students/HS"]);
        let created = ensure_ou_path(&client, "/Students/HS", &mut known)
            .await
            .unwrap();
        assert_eq!(created, 0);
    }

    /// Regression for `NeverFailsOnMissingParent`: only the leaf used to be
    /// created, so Google refused it whenever its parent was new too.
    #[tokio::test]
    async fn missing_ancestors_are_created_parent_first() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(OUS))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "x", "orgUnitPath": "/x"
            })))
            .expect(2)
            .mount(&server)
            .await;

        let mut known = known(&["/Students"]);
        let created = ensure_ou_path(&client(&server), "/Students/HS/09", &mut known)
            .await
            .unwrap();
        assert_eq!(created, 2);

        let bodies: Vec<serde_json::Value> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(bodies[0]["orgUnitPath"], "/Students/HS");
        assert_eq!(bodies[0]["parentOrgUnitPath"], "/Students");
        assert_eq!(bodies[0]["name"], "HS");
        assert_eq!(bodies[1]["orgUnitPath"], "/Students/HS/09");
        assert_eq!(bodies[1]["parentOrgUnitPath"], "/Students/HS");
        assert!(known.contains("/Students/HS/09"));
    }

    /// Regression: an OU an administrator created after the run's listing
    /// made the duplicate create fail the whole run.
    #[tokio::test]
    async fn an_ou_created_since_the_listing_is_not_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(OUS))
            .and(body_partial_json(
                serde_json::json!({"orgUnitPath": "/Staff"}),
            ))
            .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
                "error": {"code": 409, "message": "Invalid Ou Id",
                          "errors": [{"reason": "duplicate", "message": "exists"}]}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OUS))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizationUnits": [{"name": "Staff", "orgUnitPath": "/Staff"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(OUS))
            .and(body_partial_json(
                serde_json::json!({"orgUnitPath": "/Staff/Lincoln HS"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "Lincoln HS", "orgUnitPath": "/Staff/Lincoln HS"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut known = HashSet::new();
        let created = ensure_ou_path(&client(&server), "/Staff/Lincoln HS", &mut known)
            .await
            .unwrap();
        assert_eq!(created, 1, "only the OU this run made is counted");
    }

    #[tokio::test]
    async fn a_refusal_for_an_ou_that_still_does_not_exist_is_the_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(OUS))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": {"code": 403, "errors": [{"reason": "forbidden", "message": "no"}]}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OUS))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        let err = ensure_ou_path(&client(&server), "/Staff", &mut HashSet::new())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("create OU"), "{err}");
        assert!(err.contains("permission denied"), "{err}");
    }

    #[test]
    fn conforms_to_tla_google_ou_placement() {
        use chalk_formal::Value;
        let spec = chalk_formal::Spec::load("GoogleOuPlacement");
        spec.assert_value("SlashReplacement", SLASH_REPLACEMENT);
        let Value::Set(examples) = spec.value("ResolveExamples") else {
            panic!("ResolveExamples should be a set");
        };
        for example in examples {
            let Value::Tuple(parts) = &example else {
                panic!("{example} should be a tuple");
            };
            let [Value::Str(template), Value::Str(school), Value::Str(grade), Value::Tuple(segs)] =
                parts.as_slice()
            else {
                panic!("{example} should be <<template, school, grade, <<segments>>>>");
            };
            let segs: Vec<&str> = segs
                .iter()
                .map(|s| match s {
                    Value::Str(s) => s.as_str(),
                    other => panic!("segment {other} should be a string"),
                })
                .collect();
            let resolved = resolve_ou_path(template, school, grade);
            assert_eq!(resolved, format!("/{}", segs.join("/")), "{example}");
            assert_eq!(ou_segments(&resolved), segs, "{example}");
        }
    }
}
