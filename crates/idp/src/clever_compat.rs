//! Clever-compatible SSO endpoints for Chalk IDP.
//!
//! Exposes Clever's exact API paths and response shapes while reusing
//! the same OIDC infrastructure (OidcAuthorizationCode table, portal sessions, etc.).
//!
//! The router is merged at the server root, as Clever's own paths are
//! (`/oauth/authorize`, `/oauth/tokens`, `/v3.0/me`, ...).
//!
//! What a token may read is scoped to its user (formal/tla/CleverClassLinkCompat.tla):
//! a token reads its own user's data, and a teacher and their students may
//! look each other up by id, nothing more. Before, any valid token read any
//! user, and `/myteachers` → `/mystudents` walked a student's token to the
//! names and emails of every student their teachers taught.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use chalk_core::db::repository::ChalkRepository;
use chalk_core::error::ChalkError;
use chalk_core::models::common::{EnrollmentRole, RoleType, Status};
use chalk_core::models::enrollment::Enrollment;
use chalk_core::models::sso::{SsoPartner, SsoProtocol};
use chalk_core::models::user::User;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::compat_common::{
    append_query, authorize_decision, client_secret_matches, extract_client_credentials,
    find_client, issue_access_token, mint_authorization_code, redeem_authorization_code,
    resolve_bearer, role_name, AuthorizeDecision, ACCESS_TOKEN_TTL_SECS,
    GRANT_TYPE_AUTHORIZATION_CODE,
};

/// `external_ids` key the Clever id is stored under.
pub const CLEVER_ID_KEY: &str = "clever_id";
/// Clever ids are 12 bytes, hex encoded.
pub const CLEVER_ID_HEX_LEN: usize = 24;

/// Shared state for Clever-compat routes.
pub struct CleverCompatState {
    pub repo: Arc<dyn ChalkRepository>,
    pub partners: Vec<SsoPartner>,
    pub signing_key: Vec<u8>,
    pub public_url: String,
    pub district_id: String,
    pub district_name: String,
}

impl CleverCompatState {
    /// Construct a new `CleverCompatState` from its dependencies.
    pub fn new(
        repo: Arc<dyn ChalkRepository>,
        partners: Vec<SsoPartner>,
        signing_key: Vec<u8>,
        public_url: String,
        district_id: String,
        district_name: String,
    ) -> Self {
        Self {
            repo,
            partners,
            signing_key,
            public_url,
            district_id,
            district_name,
        }
    }

    /// Find a CleverCompat partner by client_id.
    fn find_partner(&self, client_id: &str) -> Option<&SsoPartner> {
        find_client(&self.partners, SsoProtocol::CleverCompat, client_id)
    }
}

// -- Discovery Document --

#[derive(Serialize)]
struct CleverDiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
    response_types_supported: Vec<String>,
    subject_types_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    scopes_supported: Vec<String>,
    grant_types_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
}

/// The paths this router serves its OAuth endpoints at. The router is merged
/// at the server root, so these are also the public paths. The discovery
/// document used to advertise `/idp/clever/...`, where nothing is mounted.
const AUTHORIZE_PATH: &str = "/oauth/authorize";
const TOKEN_PATH: &str = "/oauth/tokens";
const USERINFO_PATH: &str = "/userinfo";
const JWKS_PATH: &str = "/jwks";

async fn clever_discovery(
    State(state): State<Arc<CleverCompatState>>,
) -> Json<CleverDiscoveryDocument> {
    let base = &state.public_url;
    Json(CleverDiscoveryDocument {
        issuer: base.clone(),
        authorization_endpoint: format!("{base}{AUTHORIZE_PATH}"),
        token_endpoint: format!("{base}{TOKEN_PATH}"),
        userinfo_endpoint: format!("{base}{USERINFO_PATH}"),
        jwks_uri: format!("{base}{JWKS_PATH}"),
        response_types_supported: vec!["code".to_string()],
        subject_types_supported: vec!["public".to_string()],
        id_token_signing_alg_values_supported: vec![crate::certs::JWK_ALG.to_string()],
        scopes_supported: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ],
        grant_types_supported: vec![GRANT_TYPE_AUTHORIZATION_CODE.to_string()],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_post".to_string(),
            "client_secret_basic".to_string(),
        ],
    })
}

// -- JWKS Endpoint --

async fn clever_jwks(
    State(state): State<Arc<CleverCompatState>>,
) -> Result<Json<crate::certs::JwkSet>, CleverError> {
    crate::certs::jwks_for_key(&state.signing_key)
        .map(Json)
        .map_err(|e| CleverError::internal(format!("invalid RSA private key: {e}")))
}

// -- Authorization Endpoint (GET) --

#[derive(Deserialize)]
struct AuthorizeParams {
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    response_type: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

async fn clever_authorize(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
    Query(params): Query<AuthorizeParams>,
) -> Result<Response, CleverError> {
    // Validate client_id
    let partner = state
        .find_partner(&params.client_id)
        .ok_or_else(|| CleverError::bad_request("unknown client_id"))?;

    // Validate redirect_uri
    if !partner.oidc_redirect_uris.contains(&params.redirect_uri) {
        return Err(CleverError::bad_request("invalid redirect_uri"));
    }

    let decision = authorize_decision(state.repo.as_ref(), &headers, partner, Utc::now())
        .await
        .map_err(clever_db_err)?;

    match decision {
        AuthorizeDecision::Login => {
            // Redirect to login, preserving all params
            let return_path = build_authorize_return_url(&state.public_url, &params);
            let login_url = format!("/idp/login?redirect={}", urlencoding::encode(&return_path));
            Ok(Redirect::temporary(&login_url).into_response())
        }
        AuthorizeDecision::Denied => Ok(Redirect::temporary(&append_query(
            &params.redirect_uri,
            &[
                ("error", "access_denied"),
                ("state", params.state.as_deref().unwrap_or("")),
            ],
        ))
        .into_response()),
        AuthorizeDecision::Granted(user) => {
            // No consent page for Clever — generate code immediately
            let url = mint_authorization_code(
                state.repo.as_ref(),
                generate_clever_id(),
                &params.client_id,
                &user.sourced_id,
                &params.redirect_uri,
                params.scope.as_deref().unwrap_or("openid"),
                None,
                params.state.as_deref(),
                Utc::now(),
            )
            .await
            .map_err(clever_db_err)?;
            Ok(Redirect::temporary(&url).into_response())
        }
    }
}

fn build_authorize_return_url(public_url: &str, params: &AuthorizeParams) -> String {
    let base = format!("{public_url}{AUTHORIZE_PATH}");
    append_query(
        &base,
        &[
            ("client_id", &params.client_id),
            ("redirect_uri", &params.redirect_uri),
            (
                "response_type",
                params.response_type.as_deref().unwrap_or(""),
            ),
            ("state", params.state.as_deref().unwrap_or("")),
            ("scope", params.scope.as_deref().unwrap_or("")),
        ],
    )
}

// -- Token Endpoint --

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    code: String,
    redirect_uri: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

#[derive(Serialize)]
struct CleverTokenResponse {
    access_token: String,
    token_type: String,
    id_token: String,
    expires_in: i64,
}

/// JWT claims for the id_token.
#[derive(Serialize)]
struct CleverIdTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    district_id: String,
    user_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    given_name: String,
    family_name: String,
}

async fn clever_token(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<TokenRequest>,
) -> Result<Json<CleverTokenResponse>, CleverError> {
    if form.grant_type != GRANT_TYPE_AUTHORIZATION_CODE {
        return Err(CleverError::token_error(
            "unsupported_grant_type",
            "only authorization_code is supported",
        ));
    }

    // Authenticate the client before the code is touched.
    let (client_id, client_secret) = extract_client_credentials(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .ok_or_else(|| CleverError::token_error("invalid_client", "client credentials required"))?;
    let partner = state
        .find_partner(&client_id)
        .ok_or_else(|| CleverError::token_error("invalid_client", "unknown client_id"))?;
    if !client_secret_matches(partner, &client_secret) {
        return Err(CleverError::token_error(
            "invalid_client",
            "invalid client_secret",
        ));
    }

    let now = Utc::now();
    let oidc_code = redeem_authorization_code(
        state.repo.as_ref(),
        &form.code,
        &client_id,
        &form.redirect_uri,
        now,
    )
    .await
    .map_err(clever_db_err)?
    .map_err(|r| CleverError::token_error("invalid_grant", r.description()))?;

    // Look up the user
    let user = state
        .repo
        .get_user(&oidc_code.user_sourced_id)
        .await
        .map_err(clever_db_err)?
        .ok_or_else(|| CleverError::token_error("server_error", "user not found"))?;

    let claims = CleverIdTokenClaims {
        iss: state.public_url.clone(),
        sub: user.sourced_id.clone(),
        aud: client_id.clone(),
        exp: (now + Duration::seconds(ACCESS_TOKEN_TTL_SECS)).timestamp(),
        iat: now.timestamp(),
        district_id: state.district_id.clone(),
        user_type: role_to_clever_type(&user.role),
        email: user.email.clone(),
        given_name: user.given_name.clone(),
        family_name: user.family_name.clone(),
    };
    let id_token =
        crate::certs::sign_id_token(&state.signing_key, &claims).map_err(CleverError::internal)?;

    let access = issue_access_token(
        state.repo.as_ref(),
        &client_id,
        &user.sourced_id,
        &oidc_code.scope,
        now,
    )
    .await
    .map_err(clever_db_err)?;

    Ok(Json(CleverTokenResponse {
        access_token: access.token,
        token_type: "Bearer".to_string(),
        id_token,
        expires_in: ACCESS_TOKEN_TTL_SECS,
    }))
}

// -- What a token may read -----------------------------------------------------

/// A per-user Clever resource (`/users/{id}` and its sub-resources).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CleverResource {
    User,
    Sections,
    Schools,
    MyTeachers,
    MyStudents,
}

#[cfg(test)]
impl CleverResource {
    pub(crate) const ALL: [CleverResource; 5] = [
        CleverResource::User,
        CleverResource::Sections,
        CleverResource::Schools,
        CleverResource::MyTeachers,
        CleverResource::MyStudents,
    ];

    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            CleverResource::User => "user",
            CleverResource::Sections => "sections",
            CleverResource::Schools => "schools",
            CleverResource::MyTeachers => "myteachers",
            CleverResource::MyStudents => "mystudents",
        }
    }
}

impl CleverResource {
    /// Whether a token may read this resource of a user it stands in
    /// `relation` to. Only a user's own record is visible to the people
    /// related to them; everything hanging off it is the user's alone.
    pub(crate) fn readable_by(&self, relation: Relation) -> bool {
        match (self, relation) {
            (_, Relation::Unrelated) => false,
            (_, Relation::SelfUser) => true,
            (CleverResource::User, Relation::Related) => true,
            (
                CleverResource::Sections
                | CleverResource::Schools
                | CleverResource::MyTeachers
                | CleverResource::MyStudents,
                Relation::Related,
            ) => false,
        }
    }
}

/// How the token's user (viewer) stands to the user a request names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    SelfUser,
    /// One teaches an active class the other is an active student in.
    Related,
    Unrelated,
}

#[cfg(test)]
impl Relation {
    pub(crate) const ALL: [Relation; 3] =
        [Relation::SelfUser, Relation::Related, Relation::Unrelated];

    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Relation::SelfUser => "self",
            Relation::Related => "related",
            Relation::Unrelated => "unrelated",
        }
    }
}

fn active_classes(enrollments: &[Enrollment], role: EnrollmentRole) -> Vec<&str> {
    enrollments
        .iter()
        .filter(|e| e.status == Status::Active && e.role == role)
        .map(|e| e.class.as_str())
        .collect()
}

/// The relation between two users given each one's enrollments.
pub(crate) fn relation_between(
    viewer: &str,
    viewer_enrollments: &[Enrollment],
    target: &str,
    target_enrollments: &[Enrollment],
) -> Relation {
    if viewer == target {
        return Relation::SelfUser;
    }
    let teaches = |a: &[Enrollment], b: &[Enrollment]| {
        let taught = active_classes(a, EnrollmentRole::Teacher);
        active_classes(b, EnrollmentRole::Student)
            .iter()
            .any(|c| taught.contains(c))
    };
    if teaches(viewer_enrollments, target_enrollments)
        || teaches(target_enrollments, viewer_enrollments)
    {
        Relation::Related
    } else {
        Relation::Unrelated
    }
}

/// The user a request's Clever id names, if the token's user may read
/// `resource` of theirs. Anything else is a 404, exactly as for an id that
/// names nobody, so a token cannot even confirm who exists.
async fn readable_target(
    state: &CleverCompatState,
    viewer: &User,
    clever_id: &str,
    resource: CleverResource,
) -> Result<User, CleverError> {
    let not_found = || CleverError::not_found("user not found");
    let target = state
        .repo
        .find_user_by_external_id(CLEVER_ID_KEY, clever_id)
        .await
        .map_err(clever_db_err)?
        .ok_or_else(not_found)?;
    let relation = if target.sourced_id == viewer.sourced_id {
        Relation::SelfUser
    } else {
        let viewer_enr = state
            .repo
            .list_enrollments_for_user(&viewer.sourced_id)
            .await
            .map_err(clever_db_err)?;
        let target_enr = state
            .repo
            .list_enrollments_for_user(&target.sourced_id)
            .await
            .map_err(clever_db_err)?;
        relation_between(
            &viewer.sourced_id,
            &viewer_enr,
            &target.sourced_id,
            &target_enr,
        )
    };
    if resource.readable_by(relation) {
        Ok(target)
    } else {
        Err(not_found())
    }
}

// -- /v3.0/me and /v3.1/me --

#[derive(Serialize)]
struct CleverMeResponse {
    #[serde(rename = "type")]
    type_: String,
    data: CleverMeData,
    links: Vec<CleverLink>,
}

#[derive(Serialize)]
struct CleverMeData {
    id: String,
    district: String,
    #[serde(rename = "type")]
    type_: String,
    authorized_by: String,
    name: CleverName,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    roles: serde_json::Value,
}

#[derive(Serialize)]
struct CleverName {
    first: String,
    last: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    middle: Option<String>,
}

#[derive(Serialize)]
struct CleverLink {
    rel: String,
    uri: String,
}

async fn clever_me(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
) -> Result<Json<CleverMeResponse>, CleverError> {
    let user = extract_bearer_user(&state, &headers).await?;
    let clever_id = get_or_create_clever_id(&state, &user.sourced_id).await?;

    let user_type = role_to_clever_type(&user.role);
    let roles = build_clever_roles(&user.role);

    Ok(Json(CleverMeResponse {
        type_: "user".to_string(),
        data: CleverMeData {
            id: clever_id.clone(),
            district: state.district_id.clone(),
            type_: user_type,
            authorized_by: "district".to_string(),
            name: CleverName {
                first: user.given_name.clone(),
                last: user.family_name.clone(),
                middle: user.middle_name.clone(),
            },
            email: user.email.clone(),
            roles,
        },
        links: vec![
            CleverLink {
                rel: "self".to_string(),
                uri: format!("/v3.1/users/{clever_id}"),
            },
            CleverLink {
                rel: "canonical".to_string(),
                uri: format!("/v3.1/users/{clever_id}"),
            },
        ],
    }))
}

// -- /v3.0/users/{id} and /v3.1/users/{id} --

#[derive(Serialize)]
struct CleverUserResponse {
    data: CleverUserData,
    links: Vec<CleverLink>,
}

#[derive(Serialize)]
struct CleverUserData {
    id: String,
    district: String,
    #[serde(rename = "type")]
    type_: String,
    name: CleverName,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    roles: serde_json::Value,
    created: String,
    last_modified: String,
}

async fn clever_user_by_id(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<CleverUserResponse>, CleverError> {
    let viewer = extract_bearer_user(&state, &headers).await?;
    let user = readable_target(&state, &viewer, &user_id, CleverResource::User).await?;

    let user_type = role_to_clever_type(&user.role);
    let roles = build_clever_roles(&user.role);

    Ok(Json(CleverUserResponse {
        data: CleverUserData {
            id: user_id.clone(),
            district: state.district_id.clone(),
            type_: user_type,
            name: CleverName {
                first: user.given_name.clone(),
                last: user.family_name.clone(),
                middle: user.middle_name.clone(),
            },
            email: user.email.clone(),
            roles,
            created: user.date_last_modified.to_rfc3339(),
            last_modified: user.date_last_modified.to_rfc3339(),
        },
        links: vec![
            CleverLink {
                rel: "self".to_string(),
                uri: format!("/v3.1/users/{user_id}"),
            },
            CleverLink {
                rel: "canonical".to_string(),
                uri: format!("/v3.1/users/{user_id}"),
            },
        ],
    }))
}

// -- /v3.0/users/{id}/sections --

#[derive(Serialize)]
struct CleverSectionsResponse {
    data: Vec<CleverSectionEntry>,
}

#[derive(Serialize)]
struct CleverSectionEntry {
    data: CleverSectionData,
}

#[derive(Serialize)]
struct CleverSectionData {
    id: String,
    name: String,
    district: String,
    school: String,
    course: String,
    subject: String,
    grade: String,
}

async fn clever_user_sections(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<CleverSectionsResponse>, CleverError> {
    let viewer = extract_bearer_user(&state, &headers).await?;
    let user = readable_target(&state, &viewer, &user_id, CleverResource::Sections).await?;

    let enrollments = state
        .repo
        .list_enrollments_for_user(&user.sourced_id)
        .await
        .map_err(clever_db_err)?;

    let mut sections = Vec::new();
    for enrollment in enrollments.iter().filter(|e| e.status == Status::Active) {
        if let Ok(Some(class)) = state.repo.get_class(&enrollment.class).await {
            sections.push(CleverSectionEntry {
                data: CleverSectionData {
                    id: class.sourced_id.clone(),
                    name: class.title.clone(),
                    district: state.district_id.clone(),
                    school: class.school.clone(),
                    course: class.course.clone(),
                    subject: class.subjects.first().cloned().unwrap_or_default(),
                    grade: class.grades.first().cloned().unwrap_or_default(),
                },
            });
        }
    }

    Ok(Json(CleverSectionsResponse { data: sections }))
}

// -- /v3.0/users/{id}/schools --

#[derive(Serialize)]
struct CleverSchoolsResponse {
    data: Vec<CleverSchoolEntry>,
}

#[derive(Serialize)]
struct CleverSchoolEntry {
    data: CleverSchoolData,
}

#[derive(Serialize)]
struct CleverSchoolData {
    id: String,
    name: String,
    district: String,
    nces_id: Option<String>,
}

async fn clever_user_schools(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<CleverSchoolsResponse>, CleverError> {
    let viewer = extract_bearer_user(&state, &headers).await?;
    let user = readable_target(&state, &viewer, &user_id, CleverResource::Schools).await?;

    let mut schools = Vec::new();
    for org_id in &user.orgs {
        if let Ok(Some(org)) = state.repo.get_org(org_id).await {
            schools.push(CleverSchoolEntry {
                data: CleverSchoolData {
                    id: org.sourced_id.clone(),
                    name: org.name.clone(),
                    district: state.district_id.clone(),
                    nces_id: org.identifier.clone(),
                },
            });
        }
    }

    Ok(Json(CleverSchoolsResponse { data: schools }))
}

// -- /v3.0/users/{id}/myteachers and /mystudents --

#[derive(Serialize)]
struct CleverRelatedUsersResponse {
    data: Vec<CleverRelatedUserEntry>,
}

#[derive(Serialize)]
struct CleverRelatedUserEntry {
    data: CleverRelatedUserData,
}

#[derive(Serialize)]
struct CleverRelatedUserData {
    id: String,
    name: CleverName,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(rename = "type")]
    type_: String,
}

/// The users in `user`'s active classes holding `their_role`, where `user`
/// holds `own_role`: a student's teachers, or a teacher's students. Each is
/// someone `user` may then look up by id ([`Relation::Related`]), so the
/// links a listing hands out always resolve.
async fn related_users(
    state: &CleverCompatState,
    user: &User,
    own_role: EnrollmentRole,
    their_role: EnrollmentRole,
) -> Result<Vec<CleverRelatedUserEntry>, CleverError> {
    let enrollments = state
        .repo
        .list_enrollments_for_user(&user.sourced_id)
        .await
        .map_err(clever_db_err)?;
    let type_ = match their_role {
        EnrollmentRole::Teacher => "teacher",
        _ => "student",
    };

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for class in active_classes(&enrollments, own_role) {
        let members = state
            .repo
            .list_enrollments_for_class(class)
            .await
            .map_err(clever_db_err)?;
        for member in members
            .iter()
            .filter(|e| e.status == Status::Active && e.role == their_role)
        {
            if member.user == user.sourced_id || !seen.insert(member.user.clone()) {
                continue;
            }
            if let Ok(Some(other)) = state.repo.get_user(&member.user).await {
                let id = get_or_create_clever_id(state, &other.sourced_id).await?;
                out.push(CleverRelatedUserEntry {
                    data: CleverRelatedUserData {
                        id,
                        name: CleverName {
                            first: other.given_name.clone(),
                            last: other.family_name.clone(),
                            middle: other.middle_name.clone(),
                        },
                        email: other.email.clone(),
                        type_: type_.to_string(),
                    },
                });
            }
        }
    }
    Ok(out)
}

async fn clever_user_myteachers(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<CleverRelatedUsersResponse>, CleverError> {
    let viewer = extract_bearer_user(&state, &headers).await?;
    let user = readable_target(&state, &viewer, &user_id, CleverResource::MyTeachers).await?;
    let data = related_users(
        &state,
        &user,
        EnrollmentRole::Student,
        EnrollmentRole::Teacher,
    )
    .await?;
    Ok(Json(CleverRelatedUsersResponse { data }))
}

async fn clever_user_mystudents(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<CleverRelatedUsersResponse>, CleverError> {
    let viewer = extract_bearer_user(&state, &headers).await?;
    let user = readable_target(&state, &viewer, &user_id, CleverResource::MyStudents).await?;
    let data = related_users(
        &state,
        &user,
        EnrollmentRole::Teacher,
        EnrollmentRole::Student,
    )
    .await?;
    Ok(Json(CleverRelatedUsersResponse { data }))
}

// -- /v3.0/districts/{id} --

#[derive(Serialize)]
struct CleverDistrictResponse {
    data: CleverDistrictData,
}

#[derive(Serialize)]
struct CleverDistrictData {
    id: String,
    name: String,
}

async fn clever_district(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
    Path(district_id): Path<String>,
) -> Result<Json<CleverDistrictResponse>, CleverError> {
    verify_bearer(&state, &headers).await?;

    if district_id != state.district_id {
        return Err(CleverError::not_found("district not found"));
    }

    Ok(Json(CleverDistrictResponse {
        data: CleverDistrictData {
            id: state.district_id.clone(),
            name: state.district_name.clone(),
        },
    }))
}

// -- /userinfo --

#[derive(Serialize)]
struct CleverUserInfoResponse {
    sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    name: String,
    given_name: String,
    family_name: String,
    role: String,
    district_id: String,
}

async fn clever_userinfo(
    State(state): State<Arc<CleverCompatState>>,
    headers: HeaderMap,
) -> Result<Json<CleverUserInfoResponse>, CleverError> {
    let user = extract_bearer_user(&state, &headers).await?;

    Ok(Json(CleverUserInfoResponse {
        sub: user.sourced_id.clone(),
        email: user.email.clone(),
        name: format!("{} {}", user.given_name, user.family_name),
        given_name: user.given_name.clone(),
        family_name: user.family_name.clone(),
        role: role_name(&user.role),
        district_id: state.district_id.clone(),
    }))
}

// -- Router --

/// Build the Clever-compat router. Merged at the server root.
pub fn clever_compat_router(state: Arc<CleverCompatState>) -> Router {
    let api_routes = Router::new()
        .route("/me", get(clever_me))
        .route("/users/{id}", get(clever_user_by_id))
        .route("/users/{id}/sections", get(clever_user_sections))
        .route("/users/{id}/schools", get(clever_user_schools))
        .route("/users/{id}/myteachers", get(clever_user_myteachers))
        .route("/users/{id}/mystudents", get(clever_user_mystudents))
        .route("/districts/{id}", get(clever_district))
        .with_state(Arc::clone(&state));

    Router::new()
        .route("/.well-known/openid-configuration", get(clever_discovery))
        .route(JWKS_PATH, get(clever_jwks))
        .route(AUTHORIZE_PATH, get(clever_authorize))
        .route(TOKEN_PATH, post(clever_token))
        .route(USERINFO_PATH, get(clever_userinfo))
        .nest("/v3.0", api_routes.clone())
        .nest("/v3.1", api_routes)
        .with_state(state)
}

// -- Helpers --

/// Generate a Clever-format random value (24 hex chars): authorization codes.
fn generate_clever_id() -> String {
    crate::compat_common::generate_random_hex(CLEVER_ID_HEX_LEN / 2)
}

/// The Clever id for a user: a SHA-256 prefix of their sourcedId, so it is
/// the same however many requests mint it at once. A random id per minting
/// request let two concurrent requests for a user without one each write a
/// different id; the first caller's id then named nobody, and the partner
/// that stored it lost the user.
pub(crate) fn derive_clever_id(user_sourced_id: &str) -> String {
    let digest = Sha256::digest(format!("chalk:{CLEVER_ID_KEY}:{user_sourced_id}").as_bytes());
    hex::encode(&digest[..CLEVER_ID_HEX_LEN / 2])
}

/// Verify the bearer token was issued to an enabled Clever-compatible partner
/// and is still usable.
async fn verify_bearer(
    state: &CleverCompatState,
    headers: &HeaderMap,
) -> Result<chalk_core::models::access_token::AccessToken, CleverError> {
    resolve_bearer(state.repo.as_ref(), headers, Utc::now(), |client| {
        state.find_partner(client).is_some()
    })
    .await
    .map_err(clever_db_err)?
    .map_err(|r| CleverError::unauthorized(r.description()))
}

/// The user the bearer token was issued for.
async fn extract_bearer_user(
    state: &CleverCompatState,
    headers: &HeaderMap,
) -> Result<User, CleverError> {
    let token = verify_bearer(state, headers).await?;
    state
        .repo
        .get_user(&token.user_sourced_id)
        .await
        .map_err(clever_db_err)?
        .ok_or_else(|| CleverError::internal("user not found"))
}

/// Get or create a Clever-format external ID for a user. Ids minted before
/// ids were derived are kept as they are.
async fn get_or_create_clever_id(
    state: &CleverCompatState,
    user_sourced_id: &str,
) -> Result<String, CleverError> {
    let mut ext_ids = state
        .repo
        .get_external_ids(user_sourced_id)
        .await
        .map_err(clever_db_err)?;

    if let Some(serde_json::Value::String(cid)) = ext_ids.get(CLEVER_ID_KEY) {
        return Ok(cid.clone());
    }

    let clever_id = derive_clever_id(user_sourced_id);
    ext_ids.insert(
        CLEVER_ID_KEY.to_string(),
        serde_json::Value::String(clever_id.clone()),
    );
    state
        .repo
        .set_external_ids(user_sourced_id, &ext_ids)
        .await
        .map_err(clever_db_err)?;

    Ok(clever_id)
}

/// Convert RoleType to Clever user type string.
///
/// Uses exhaustive match (no wildcard) so that adding a new RoleType variant
/// produces a compile error, forcing an explicit mapping decision.
///
/// A relative maps like a guardian or parent: to the generic `staff` type.
fn role_to_clever_type(role: &RoleType) -> String {
    match role {
        RoleType::Student => "student".to_string(),
        RoleType::Teacher => "teacher".to_string(),
        RoleType::Administrator => "district_admin".to_string(),
        RoleType::Aide
        | RoleType::Proctor
        | RoleType::Guardian
        | RoleType::Parent
        | RoleType::Relative => "staff".to_string(),
    }
}

/// Build Clever roles JSON object.
///
/// Uses exhaustive match (no wildcard) so that adding a new RoleType variant
/// produces a compile error, forcing an explicit mapping decision.
fn build_clever_roles(role: &RoleType) -> serde_json::Value {
    match role {
        RoleType::Student => serde_json::json!({
            "student": {}
        }),
        RoleType::Teacher => serde_json::json!({
            "teacher": {}
        }),
        RoleType::Administrator => serde_json::json!({
            "district_admin": {}
        }),
        RoleType::Aide
        | RoleType::Proctor
        | RoleType::Guardian
        | RoleType::Parent
        | RoleType::Relative => serde_json::json!({
            "staff": {}
        }),
    }
}

// -- Error types --

/// Clever-specific error response.
struct CleverError {
    status: StatusCode,
    error: String,
    description: String,
}

impl CleverError {
    fn bad_request(desc: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_request".to_string(),
            description: desc.to_string(),
        }
    }

    fn unauthorized(desc: &str) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "unauthorized".to_string(),
            description: desc.to_string(),
        }
    }

    fn not_found(desc: &str) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            error: "not_found".to_string(),
            description: desc.to_string(),
        }
    }

    fn internal(desc: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error".to_string(),
            description: desc.into(),
        }
    }

    fn token_error(error: &str, desc: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: error.to_string(),
            description: desc.to_string(),
        }
    }
}

impl IntoResponse for CleverError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.error,
            "error_description": self.description,
        });
        (self.status, Json(body)).into_response()
    }
}

fn clever_db_err(e: ChalkError) -> CleverError {
    CleverError::internal(format!("database error: {e}"))
}

// -- Unit Tests --

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use base64::Engine;
    use chalk_core::db::repository::{AccessTokenRepository, OidcCodeRepository};
    use chalk_core::db::sqlite::SqliteRepository;
    use chalk_core::models::access_token::AccessToken;
    use chalk_core::models::sso::{
        OidcAuthorizationCode, SsoPartner, SsoPartnerSource, SsoProtocol,
    };
    use chrono::Utc;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use tower::ServiceExt;

    /// Generate a test RSA key pair and return PEM bytes.
    fn test_signing_key() -> Vec<u8> {
        // rsa 0.9 is built against rand_core 0.6 while rand 0.9 uses 0.9, so an
        // RNG from `rand` no longer satisfies its bound. Take the one rsa itself
        // re-exports rather than pinning rand back.
        let mut rng = rsa::rand_core::OsRng;
        let private_key =
            rsa::RsaPrivateKey::new(&mut rng, 2048).expect("failed to generate RSA key");
        let pem = private_key
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .expect("failed to encode PEM");
        pem.as_bytes().to_vec()
    }

    fn test_partner() -> SsoPartner {
        SsoPartner {
            id: "partner-clever-1".to_string(),
            name: "Test Clever App".to_string(),
            logo_url: None,
            protocol: SsoProtocol::CleverCompat,
            enabled: true,
            source: SsoPartnerSource::Toml,
            tenant_id: None,
            roles: vec![],
            audience: None,
            saml_entity_id: None,
            saml_acs_url: None,
            oidc_client_id: Some("test-clever-client".to_string()),
            oidc_client_secret: Some("test-clever-secret".to_string()),
            oidc_redirect_uris: vec!["https://app.example.com/clever/callback".to_string()],
            launch_url: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    async fn test_repo() -> SqliteRepository {
        use chalk_core::db::DatabasePool;
        let pool = DatabasePool::new_sqlite_memory().await.expect("memory DB");
        match pool {
            DatabasePool::Sqlite(p) => SqliteRepository::new(p),

            DatabasePool::Postgres(_) => unreachable!("test setup uses sqlite memory"),
        }
    }

    fn test_state(repo: SqliteRepository, key: Vec<u8>) -> Arc<CleverCompatState> {
        let repo: Arc<dyn ChalkRepository> = Arc::new(repo);
        Arc::new(CleverCompatState {
            repo,
            partners: vec![test_partner()],
            signing_key: key,
            public_url: "https://chalk.school.edu".to_string(),
            district_id: "district-001".to_string(),
            district_name: "Test School District".to_string(),
        })
    }

    fn test_app(state: Arc<CleverCompatState>) -> Router {
        clever_compat_router(state)
    }

    async fn create_test_user(repo: &SqliteRepository) {
        use chalk_core::db::repository::{OrgRepository, UserRepository};
        use chalk_core::models::common::{OrgType, RoleType, Status};
        use chalk_core::models::org::Org;
        use chalk_core::models::user::User;

        let org = Org {
            sourced_id: "org-1".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "Test School".to_string(),
            org_type: OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        };
        repo.upsert_org(&org).await.unwrap();

        let user = User {
            sourced_id: "user-1".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: "jdoe".to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "John".to_string(),
            family_name: "Doe".to_string(),
            middle_name: Some("M".to_string()),
            role: RoleType::Student,
            identifier: None,
            email: Some("jdoe@school.edu".to_string()),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["org-1".to_string()],
            grades: vec!["09".to_string()],
        };
        repo.upsert_user(&user).await.unwrap();
    }

    async fn create_access_token(repo: &SqliteRepository) -> String {
        token_for(
            repo,
            "test-access-token-123abc",
            "test-clever-client",
            "user-1",
        )
        .await
    }

    async fn token_for(repo: &SqliteRepository, token: &str, client: &str, user: &str) -> String {
        repo.create_access_token(&AccessToken::issue(
            token.to_string(),
            client,
            user,
            "openid",
            Utc::now(),
            3600,
        ))
        .await
        .unwrap();
        token.to_string()
    }

    #[tokio::test]
    async fn discovery_has_clever_paths() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(doc["issuer"], "https://chalk.school.edu");
        assert_eq!(
            doc["authorization_endpoint"],
            "https://chalk.school.edu/oauth/authorize"
        );
        assert_eq!(
            doc["token_endpoint"],
            "https://chalk.school.edu/oauth/tokens"
        );
        assert_eq!(
            doc["userinfo_endpoint"],
            "https://chalk.school.edu/userinfo"
        );
        assert_eq!(doc["jwks_uri"], "https://chalk.school.edu/jwks");
    }

    #[tokio::test]
    async fn authorize_rejects_unknown_client_id() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/oauth/authorize?client_id=unknown&redirect_uri=https://evil.com&response_type=code")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let err: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(err["error_description"]
            .as_str()
            .unwrap()
            .contains("client_id"));
    }

    #[tokio::test]
    async fn authorize_rejects_invalid_redirect_uri() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/oauth/authorize?client_id=test-clever-client&redirect_uri=https://evil.com/callback&response_type=code")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let err: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(err["error_description"]
            .as_str()
            .unwrap()
            .contains("redirect_uri"));
    }

    #[tokio::test]
    async fn authorize_redirects_to_login_without_session() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/oauth/authorize?client_id=test-clever-client&redirect_uri=https://app.example.com/clever/callback&response_type=code")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.starts_with("/idp/login?redirect="));
    }

    #[tokio::test]
    async fn authorize_generates_code_with_session() {
        use chalk_core::db::repository::PortalSessionRepository;
        use chalk_core::models::sso::PortalSession;

        let key = test_signing_key();
        let repo = test_repo().await;
        create_test_user(&repo).await;

        // Create a portal session
        let now = Utc::now();
        let session = PortalSession {
            id: "session-abc".to_string(),
            user_sourced_id: "user-1".to_string(),
            created_at: now,
            expires_at: now + Duration::hours(8),
        };
        repo.create_portal_session(&session).await.unwrap();

        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/oauth/authorize?client_id=test-clever-client&redirect_uri=https://app.example.com/clever/callback&response_type=code&state=mystate")
                    .header("cookie", "chalk_portal=session-abc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.starts_with("https://app.example.com/clever/callback?code="));
        assert!(location.contains("state=mystate"));
        // Clever IDs are 24-char hex
        let code_start = location.find("code=").unwrap() + 5;
        let code_end = location.find("&state").unwrap_or(location.len());
        let code = &location[code_start..code_end];
        assert_eq!(code.len(), 24);
    }

    #[tokio::test]
    async fn token_exchange_works() {
        let key = test_signing_key();
        let repo = test_repo().await;
        create_test_user(&repo).await;

        // Create a valid auth code
        let now = Utc::now();
        let code = OidcAuthorizationCode {
            code: "clever-auth-code-123456".to_string(),
            client_id: "test-clever-client".to_string(),
            user_sourced_id: "user-1".to_string(),
            redirect_uri: "https://app.example.com/clever/callback".to_string(),
            scope: "openid".to_string(),
            nonce: None,
            created_at: now,
            expires_at: now + Duration::minutes(10),
        };
        repo.create_oidc_code(&code).await.unwrap();

        let state = test_state(repo, key);
        let app = test_app(state);

        let body = "grant_type=authorization_code&code=clever-auth-code-123456&redirect_uri=https%3A%2F%2Fapp.example.com%2Fclever%2Fcallback&client_id=test-clever-client&client_secret=test-clever-secret";
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/tokens")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let token_resp: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();

        assert_eq!(token_resp["token_type"], "Bearer");
        assert!(token_resp["access_token"].is_string());
        assert!(token_resp["id_token"].is_string());

        // Verify id_token contains district_id
        let id_token = token_resp["id_token"].as_str().unwrap();
        let parts: Vec<&str> = id_token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(claims["district_id"], "district-001");
        assert_eq!(claims["user_type"], "student");
    }

    #[tokio::test]
    async fn me_returns_clever_format() {
        let key = test_signing_key();
        let repo = test_repo().await;
        create_test_user(&repo).await;
        let access_token = create_access_token(&repo).await;

        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v3.0/me")
                    .header("authorization", format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let me: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(me["type"], "user");
        assert_eq!(me["data"]["district"], "district-001");
        assert_eq!(me["data"]["type"], "student");
        assert_eq!(me["data"]["authorized_by"], "district");
        assert_eq!(me["data"]["name"]["first"], "John");
        assert_eq!(me["data"]["name"]["last"], "Doe");
        assert_eq!(me["data"]["name"]["middle"], "M");
        assert_eq!(me["data"]["email"], "jdoe@school.edu");
        assert!(me["data"]["roles"]["student"].is_object());
        assert!(me["links"].is_array());

        // Clever ID should be 24-char hex
        let clever_id = me["data"]["id"].as_str().unwrap();
        assert_eq!(clever_id.len(), 24);
    }

    #[tokio::test]
    async fn users_id_returns_user() {
        let key = test_signing_key();
        let repo = test_repo().await;
        create_test_user(&repo).await;
        let access_token = create_access_token(&repo).await;

        // First get the clever_id via /me
        let state = test_state(repo, key);
        let app = test_app(Arc::clone(&state));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v3.0/me")
                    .header("authorization", format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let me: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let clever_id = me["data"]["id"].as_str().unwrap();

        // Now fetch by ID
        let app = test_app(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/v3.0/users/{clever_id}"))
                    .header("authorization", format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let user_resp: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(user_resp["data"]["id"], clever_id);
        assert_eq!(user_resp["data"]["name"]["first"], "John");
        assert_eq!(user_resp["data"]["name"]["last"], "Doe");
        assert_eq!(user_resp["data"]["district"], "district-001");
        assert!(user_resp["links"].is_array());
    }

    #[tokio::test]
    async fn districts_id_returns_info() {
        let key = test_signing_key();
        let repo = test_repo().await;
        create_test_user(&repo).await;
        let access_token = create_access_token(&repo).await;

        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v3.0/districts/district-001")
                    .header("authorization", format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let district: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(district["data"]["id"], "district-001");
        assert_eq!(district["data"]["name"], "Test School District");
    }

    #[tokio::test]
    async fn userinfo_includes_district_id() {
        let key = test_signing_key();
        let repo = test_repo().await;
        create_test_user(&repo).await;
        let access_token = create_access_token(&repo).await;

        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/userinfo")
                    .header("authorization", format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let userinfo: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(userinfo["sub"], "user-1");
        assert_eq!(userinfo["district_id"], "district-001");
        assert_eq!(userinfo["email"], "jdoe@school.edu");
        assert_eq!(userinfo["name"], "John Doe");
        assert_eq!(userinfo["given_name"], "John");
        assert_eq!(userinfo["family_name"], "Doe");
        assert_eq!(userinfo["role"], "student");
    }

    // -- role_to_clever_type exhaustive tests (Issue #6) --

    #[test]
    fn role_to_clever_type_student() {
        assert_eq!(role_to_clever_type(&RoleType::Student), "student");
    }

    #[test]
    fn role_to_clever_type_teacher() {
        assert_eq!(role_to_clever_type(&RoleType::Teacher), "teacher");
    }

    #[test]
    fn role_to_clever_type_administrator() {
        assert_eq!(
            role_to_clever_type(&RoleType::Administrator),
            "district_admin"
        );
    }

    #[test]
    fn role_to_clever_type_aide() {
        assert_eq!(role_to_clever_type(&RoleType::Aide), "staff");
    }

    #[test]
    fn role_to_clever_type_proctor() {
        assert_eq!(role_to_clever_type(&RoleType::Proctor), "staff");
    }

    #[test]
    fn role_to_clever_type_guardian() {
        assert_eq!(role_to_clever_type(&RoleType::Guardian), "staff");
    }

    #[test]
    fn role_to_clever_type_parent() {
        assert_eq!(role_to_clever_type(&RoleType::Parent), "staff");
    }

    /// OneRoster's `relative` role maps like guardian and parent.
    #[test]
    fn role_to_clever_type_relative() {
        assert_eq!(role_to_clever_type(&RoleType::Relative), "staff");
        assert_eq!(
            build_clever_roles(&RoleType::Relative),
            serde_json::json!({"staff": {}})
        );
    }

    // -- build_clever_roles exhaustive tests --

    #[test]
    fn build_clever_roles_student() {
        let roles = build_clever_roles(&RoleType::Student);
        assert!(roles["student"].is_object());
    }

    #[test]
    fn build_clever_roles_teacher() {
        let roles = build_clever_roles(&RoleType::Teacher);
        assert!(roles["teacher"].is_object());
    }

    #[test]
    fn build_clever_roles_administrator() {
        let roles = build_clever_roles(&RoleType::Administrator);
        assert!(roles["district_admin"].is_object());
    }

    #[test]
    fn build_clever_roles_aide_maps_to_staff() {
        let roles = build_clever_roles(&RoleType::Aide);
        assert!(roles["staff"].is_object());
    }

    #[test]
    fn build_clever_roles_proctor_maps_to_staff() {
        let roles = build_clever_roles(&RoleType::Proctor);
        assert!(roles["staff"].is_object());
    }

    #[test]
    fn build_clever_roles_guardian_maps_to_staff() {
        let roles = build_clever_roles(&RoleType::Guardian);
        assert!(roles["staff"].is_object());
    }

    #[test]
    fn build_clever_roles_parent_maps_to_staff() {
        let roles = build_clever_roles(&RoleType::Parent);
        assert!(roles["staff"].is_object());
    }

    // -- JWKS handler accepts both PKCS#1 and PKCS#8 PEM (Bug 1) --

    async fn jwks_with_key(pem: Vec<u8>) -> serde_json::Value {
        let repo = test_repo().await;
        let state = test_state(repo, pem);
        let app = test_app(state);

        let resp = app
            .oneshot(Request::builder().uri("/jwks").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn jwks_accepts_pkcs1_and_pkcs8_with_identical_output() {
        use rsa::pkcs1::EncodeRsaPrivateKey as _;
        use rsa::pkcs8::EncodePrivateKey as _;

        // rsa 0.9 is built against rand_core 0.6 while rand 0.9 uses 0.9, so an
        // RNG from `rand` no longer satisfies its bound. Take the one rsa itself
        // re-exports rather than pinning rand back.
        let mut rng = rsa::rand_core::OsRng;
        let private_key =
            rsa::RsaPrivateKey::new(&mut rng, 2048).expect("failed to generate RSA key");

        let pkcs1_pem = private_key
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .expect("pkcs1 encode")
            .as_bytes()
            .to_vec();
        let pkcs8_pem = private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .expect("pkcs8 encode")
            .as_bytes()
            .to_vec();

        // Sanity: the two encodings advertise different PEM type labels.
        assert!(std::str::from_utf8(&pkcs1_pem)
            .unwrap()
            .contains("BEGIN RSA PRIVATE KEY"));
        assert!(std::str::from_utf8(&pkcs8_pem)
            .unwrap()
            .contains("BEGIN PRIVATE KEY"));

        let from_pkcs1 = jwks_with_key(pkcs1_pem).await;
        let from_pkcs8 = jwks_with_key(pkcs8_pem).await;

        let jwk1 = &from_pkcs1["keys"][0];
        let jwk8 = &from_pkcs8["keys"][0];

        assert_eq!(jwk1["kty"], "RSA");
        assert_eq!(jwk8["kty"], "RSA");
        assert!(jwk1["n"].is_string() && !jwk1["n"].as_str().unwrap().is_empty());
        assert!(jwk1["e"].is_string() && !jwk1["e"].as_str().unwrap().is_empty());

        // Same key, different encoding -> identical JWK modulus / exponent.
        assert_eq!(jwk1["n"], jwk8["n"]);
        assert_eq!(jwk1["e"], jwk8["e"]);
    }

    // -- Scoping regressions --

    use chalk_core::db::repository::{
        ClassRepository, CourseRepository, EnrollmentRepository, ExternalIdRepository,
        OrgRepository, UserRepository,
    };
    use chalk_core::models::class::Class;
    use chalk_core::models::common::{ClassType, OrgType};
    use chalk_core::models::course::Course;
    use chalk_core::models::org::Org;

    fn person(id: &str, role: RoleType) -> User {
        User {
            sourced_id: id.to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: id.to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: id.to_string(),
            family_name: "X".to_string(),
            middle_name: None,
            role,
            identifier: None,
            email: Some(format!("{id}@school.edu")),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["org-1".to_string()],
            grades: vec![],
        }
    }

    fn enrollment(id: &str, user: &str, class: &str, role: EnrollmentRole) -> Enrollment {
        Enrollment {
            sourced_id: id.to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            user: user.to_string(),
            class: class.to_string(),
            school: "org-1".to_string(),
            role,
            primary: None,
            begin_date: None,
            end_date: None,
        }
    }

    /// A teacher, their student, a stranger in another class, each with a
    /// Clever id and a token issued to the Clever partner.
    async fn roster() -> Arc<CleverCompatState> {
        let repo = test_repo().await;
        repo.upsert_org(&Org {
            sourced_id: "org-1".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "School".to_string(),
            org_type: OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        })
        .await
        .unwrap();
        repo.upsert_course(&Course {
            sourced_id: "course-1".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            title: "Course".to_string(),
            school_year: None,
            course_code: None,
            org: "org-1".to_string(),
            grades: vec![],
            subjects: vec![],
        })
        .await
        .unwrap();
        for class in ["class-a", "class-b"] {
            repo.upsert_class(&Class {
                sourced_id: class.to_string(),
                status: Status::Active,
                date_last_modified: Utc::now(),
                metadata: None,
                title: class.to_string(),
                class_code: None,
                class_type: ClassType::Scheduled,
                location: None,
                grades: vec![],
                subjects: vec![],
                course: "course-1".to_string(),
                school: "org-1".to_string(),
                terms: vec![],
                periods: vec![],
            })
            .await
            .unwrap();
        }
        for (id, role) in [
            ("teacher", RoleType::Teacher),
            ("student", RoleType::Student),
            ("stranger", RoleType::Student),
        ] {
            repo.upsert_user(&person(id, role)).await.unwrap();
            let mut ids = serde_json::Map::new();
            ids.insert(
                CLEVER_ID_KEY.to_string(),
                serde_json::Value::String(format!("cid-{id}")),
            );
            repo.set_external_ids(id, &ids).await.unwrap();
            token_for(&repo, &format!("tok-{id}"), "test-clever-client", id).await;
        }
        for e in [
            enrollment("e1", "teacher", "class-a", EnrollmentRole::Teacher),
            enrollment("e2", "student", "class-a", EnrollmentRole::Student),
            enrollment("e3", "stranger", "class-b", EnrollmentRole::Student),
        ] {
            repo.upsert_enrollment(&e).await.unwrap();
        }
        // No id_token is signed here; skip the slow RSA key generation.
        test_state(repo, vec![])
    }

    async fn get(
        state: &Arc<CleverCompatState>,
        token: &str,
        uri: &str,
    ) -> (StatusCode, serde_json::Value) {
        let resp = test_app(state.clone())
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    #[test]
    fn conforms_to_tla_clever_classlink_compat() {
        let spec = chalk_formal::Spec::load("CleverClassLinkCompat");
        spec.assert_mapping(
            "CleverReadable",
            CleverResource::ALL,
            |r| r.as_str(),
            |r| {
                chalk_formal::Value::Set(
                    Relation::ALL
                        .iter()
                        .filter(|rel| r.readable_by(**rel))
                        .map(|rel| chalk_formal::Value::from(rel.as_str()))
                        .collect(),
                )
            },
        );
        // ClassLink's /v2/my/info resolves only the token's own user.
        spec.assert_strings("ClassLinkReadable", [Relation::SelfUser.as_str()]);
        // The Clever user type for every role, from the exhaustive match;
        // build_clever_roles keys its object by the same type.
        spec.assert_mapping(
            "CleverUserTypes",
            RoleType::ALL,
            |r| r.as_str(),
            |r| {
                let kind = role_to_clever_type(r);
                assert_eq!(
                    build_clever_roles(r)
                        .as_object()
                        .unwrap()
                        .keys()
                        .collect::<Vec<_>>(),
                    vec![&kind]
                );
                kind
            },
        );
        spec.assert_value("CleverIdKey", CLEVER_ID_KEY);
        spec.assert_int("CleverIdHexLength", CLEVER_ID_HEX_LEN as i64);
        assert_eq!(derive_clever_id("u").len(), CLEVER_ID_HEX_LEN);
    }

    /// Any valid token used to read any user. Now: yourself, or (for the
    /// record only) a teacher/student you share a class with; anyone else is
    /// a 404, the same answer as for an id that names nobody.
    #[tokio::test]
    async fn a_token_reads_only_itself_and_related_users() {
        let state = roster().await;
        let (s, _) = get(&state, "tok-student", "/v3.0/users/cid-stranger").await;
        assert_eq!(s, StatusCode::NOT_FOUND, "a stranger's record");
        let (s, _) = get(&state, "tok-student", "/v3.0/users/cid-stranger/sections").await;
        assert_eq!(s, StatusCode::NOT_FOUND, "a stranger's sections");
        let (s, body) = get(&state, "tok-student", "/v3.0/users/cid-teacher").await;
        assert_eq!(s, StatusCode::OK, "their own teacher: {body}");
        let (s, _) = get(&state, "tok-teacher", "/v3.0/users/cid-student").await;
        assert_eq!(s, StatusCode::OK, "their own student");
        let (s, _) = get(&state, "tok-teacher", "/v3.0/users/cid-stranger").await;
        assert_eq!(s, StatusCode::NOT_FOUND, "someone else's student");
        // Related users see each other's record, not what hangs off it.
        let (s, _) = get(&state, "tok-student", "/v3.0/users/cid-teacher/mystudents").await;
        assert_eq!(s, StatusCode::NOT_FOUND, "the teacher's roster");
        let (s, _) = get(&state, "tok-teacher", "/v3.0/users/cid-student/schools").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    /// The listings are "my teachers" for a student and "my students" for a
    /// teacher, active enrollments only, never the caller themself; and
    /// every id they hand out resolves with the same token.
    #[tokio::test]
    async fn listings_return_related_users_whose_links_resolve() {
        let state = roster().await;
        let (s, body) = get(&state, "tok-student", "/v3.0/users/cid-student/myteachers").await;
        assert_eq!(s, StatusCode::OK);
        let ids: Vec<&str> = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["data"]["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["cid-teacher"]);
        for id in ids {
            let (s, _) = get(&state, "tok-student", &format!("/v3.0/users/{id}")).await;
            assert_eq!(s, StatusCode::OK);
        }
        let (_, body) = get(&state, "tok-teacher", "/v3.0/users/cid-teacher/mystudents").await;
        let ids: Vec<&str> = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["data"]["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["cid-student"], "not the stranger, not the teacher");
        // A student has no students: classmates are not listed.
        let (_, body) = get(&state, "tok-student", "/v3.0/users/cid-student/mystudents").await;
        assert!(body["data"].as_array().unwrap().is_empty());
    }

    /// A token issued to an OIDC client, or to a Clever partner since
    /// disabled, is not a Clever API credential.
    #[tokio::test]
    async fn api_refuses_tokens_of_other_protocols_and_disabled_partners() {
        let repo = test_repo().await;
        create_test_user(&repo).await;
        token_for(&repo, "oidc-tok", "some-oidc-client", "user-1").await;
        token_for(&repo, "off-tok", "off-clever-client", "user-1").await;
        let mut oidc = test_partner();
        oidc.protocol = SsoProtocol::Oidc;
        oidc.oidc_client_id = Some("some-oidc-client".to_string());
        let mut off = test_partner();
        off.enabled = false;
        off.oidc_client_id = Some("off-clever-client".to_string());
        let state = Arc::new(CleverCompatState {
            repo: Arc::new(repo),
            partners: vec![test_partner(), oidc, off],
            signing_key: vec![],
            public_url: "https://chalk.school.edu".to_string(),
            district_id: "district-001".to_string(),
            district_name: "D".to_string(),
        });
        for tok in ["oidc-tok", "off-tok"] {
            for uri in ["/v3.0/me", "/userinfo"] {
                let (s, _) = get(&state, tok, uri).await;
                assert_eq!(s, StatusCode::UNAUTHORIZED, "{tok} {uri}");
            }
        }
    }

    /// Two requests minting a user's Clever id at once used to write two
    /// different random ids, leaving the first caller's naming nobody. The id
    /// is derived from the sourcedId now, so racing mints agree.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_minting_hands_out_one_stable_id() {
        let repo = test_repo().await;
        create_test_user(&repo).await;
        let token = create_access_token(&repo).await;
        let state = test_state(repo, vec![]);
        let (a, b) = tokio::join!(
            get(&state, &token, "/v3.0/me"),
            get(&state, &token, "/v3.1/me")
        );
        let id_a = a.1["data"]["id"].as_str().unwrap().to_string();
        let id_b = b.1["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(id_a, id_b);
        assert_eq!(id_a, derive_clever_id("user-1"));
        let (s, _) = get(&state, &token, &format!("/v3.0/users/{id_a}")).await;
        assert_eq!(s, StatusCode::OK, "the handed-out id resolves");
        assert_ne!(derive_clever_id("user-1"), derive_clever_id("user-2"));
    }

    /// The router is merged at the server root; every endpoint the discovery
    /// document advertises must be one it serves. It used to advertise
    /// `/idp/clever/...`, where nothing is mounted, and sent a user who had to
    /// log in first back to `/idp/clever/oauth/authorize`, a 404.
    #[tokio::test]
    async fn discovery_endpoints_and_the_login_return_url_are_served() {
        let state = test_state(test_repo().await, vec![]);
        let resp = test_app(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let resp = test_app(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/oauth/authorize?client_id=test-clever-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fclever%2Fcallback")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let login = resp.headers()["location"].to_str().unwrap().to_string();
        let return_url = urlencoding::decode(login.split("redirect=").nth(1).unwrap())
            .unwrap()
            .into_owned();
        let mut urls: Vec<(String, &str)> =
            ["authorization_endpoint", "userinfo_endpoint", "jwks_uri"]
                .iter()
                .map(|k| (doc[*k].as_str().unwrap().to_string(), "GET"))
                .collect();
        urls.push((doc["token_endpoint"].as_str().unwrap().to_string(), "POST"));
        urls.push((return_url, "GET"));
        for (url, method) in urls {
            let path = url
                .strip_prefix("https://chalk.school.edu")
                .unwrap_or_else(|| panic!("{url} is not on this server"));
            let resp = test_app(state.clone())
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_ne!(resp.status(), StatusCode::NOT_FOUND, "{method} {path}");
            assert_ne!(
                resp.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
        }
    }

    /// The token endpoint used to check a code and delete it afterwards, so
    /// two requests could both pass the checks; the second now fails.
    #[tokio::test]
    async fn a_clever_code_is_single_use() {
        let repo = test_repo().await;
        create_test_user(&repo).await;
        let now = Utc::now();
        repo.create_oidc_code(&OidcAuthorizationCode {
            code: "c1".to_string(),
            client_id: "test-clever-client".to_string(),
            user_sourced_id: "user-1".to_string(),
            redirect_uri: "https://app.example.com/clever/callback".to_string(),
            scope: "openid".to_string(),
            nonce: None,
            created_at: now,
            expires_at: now + Duration::minutes(10),
        })
        .await
        .unwrap();
        let state = test_state(repo, test_signing_key());
        let body = "grant_type=authorization_code&code=c1&redirect_uri=https%3A%2F%2Fapp.example.com%2Fclever%2Fcallback&client_id=test-clever-client&client_secret=test-clever-secret";
        let mut statuses = vec![];
        for _ in 0..2 {
            let resp = test_app(state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/tokens")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(resp.status());
        }
        assert_eq!(statuses, [StatusCode::OK, StatusCode::BAD_REQUEST]);
    }
}
