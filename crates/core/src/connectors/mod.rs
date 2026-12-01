pub mod infinite_campus;
pub mod oneroster_client;
pub mod oneroster_csv;
pub mod powerschool;
pub mod skyward;

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use tracing::info;

use crate::error::Result;
use crate::models::{
    academic_session::AcademicSession, class::Class, course::Course, demographics::Demographics,
    enrollment::Enrollment, org::Org, user::User,
};
use async_trait::async_trait;

use self::oneroster_client::OneRosterClient;
use self::powerschool::models::{
    AcademicSessionsResponse, ClassesResponse, CoursesResponse, DemographicsListResponse,
    EnrollmentsResponse, OrgsResponse, UsersResponse,
};

/// Payload containing all synced data from an SIS.
#[derive(Debug, Default)]
pub struct SyncPayload {
    pub orgs: Vec<Org>,
    pub academic_sessions: Vec<AcademicSession>,
    pub users: Vec<User>,
    pub courses: Vec<Course>,
    pub classes: Vec<Class>,
    pub enrollments: Vec<Enrollment>,
    pub demographics: Vec<Demographics>,
}

impl SyncPayload {
    /// Remove the given users together with every record that points at
    /// them: their enrollments, their demographics row, and their place in
    /// other users' `agents`.
    ///
    /// A mapper that drops a user must drop its dependents too. Enrollments
    /// and demographics carry a foreign key to `users`, so a single orphaned
    /// enrollment fails the whole persist -- every sync, until the SIS record
    /// is fixed.
    pub fn without_users(mut self, dropped: &BTreeSet<String>) -> Self {
        if dropped.is_empty() {
            return self;
        }
        self.users.retain(|u| !dropped.contains(&u.sourced_id));
        for user in &mut self.users {
            user.agents.retain(|a| !dropped.contains(a));
        }
        self.enrollments.retain(|e| !dropped.contains(&e.user));
        self.demographics
            .retain(|d| !dropped.contains(&d.sourced_id));
        self
    }
}

/// Trait for SIS connector implementations.
#[async_trait]
pub trait SisConnector: Send + Sync {
    async fn full_sync(&self) -> Result<SyncPayload>;
    async fn test_connection(&self) -> Result<()>;
    fn provider_name(&self) -> &str;
}

/// Every OneRoster 1.1 collection a REST full sync reads, as
/// `(endpoint path, JSON wrapper key)`, in the order it reads them.
pub const ONEROSTER_COLLECTIONS: [(&str, &str); 7] = [
    ("/orgs", "orgs"),
    ("/academicSessions", "academicSessions"),
    ("/users", "users"),
    ("/courses", "courses"),
    ("/classes", "classes"),
    ("/enrollments", "enrollments"),
    ("/demographics", "demographics"),
];

/// The provider-specific half of a OneRoster REST sync: how a raw payload,
/// exactly as the SIS sent it, is cleaned up before it is persisted.
pub trait RosterNormalizer {
    /// Normalize a whole raw payload. Whole rather than per collection so a
    /// rule that removes records can keep the payload referentially intact.
    fn normalize(raw: SyncPayload) -> Result<SyncPayload>;
}

/// Read every page of one collection and flatten the pages' records.
async fn fetch_collection<R, T>(
    client: &OneRosterClient,
    (endpoint, wrapper_key): (&str, &str),
    records: fn(R) -> Vec<T>,
) -> Result<Vec<T>>
where
    R: DeserializeOwned,
{
    let pages: Vec<R> = client.get_all(endpoint, wrapper_key).await?;
    let all: Vec<T> = pages.into_iter().flat_map(records).collect();
    info!(endpoint, count = all.len(), "Fetched collection");
    Ok(all)
}

/// A full sync from any OneRoster 1.1 REST SIS: authenticate, read every
/// collection in [`ONEROSTER_COLLECTIONS`] order, then normalize. Any failed
/// request fails the whole sync, so a partial roster is never returned.
pub async fn fetch_oneroster_payload<N: RosterNormalizer>(
    client: &OneRosterClient,
    provider: &str,
) -> Result<SyncPayload> {
    info!(provider, "Starting full sync");
    client.authenticate().await?;

    let [orgs, sessions, users, courses, classes, enrollments, demographics] =
        ONEROSTER_COLLECTIONS;
    // Struct fields are evaluated in the order written, so the requests go
    // out in ONEROSTER_COLLECTIONS order, one collection at a time.
    let raw = SyncPayload {
        orgs: fetch_collection(client, orgs, |r: OrgsResponse| r.orgs).await?,
        academic_sessions: fetch_collection(client, sessions, |r: AcademicSessionsResponse| {
            r.academic_sessions
        })
        .await?,
        users: fetch_collection(client, users, |r: UsersResponse| r.users).await?,
        courses: fetch_collection(client, courses, |r: CoursesResponse| r.courses).await?,
        classes: fetch_collection(client, classes, |r: ClassesResponse| r.classes).await?,
        enrollments: fetch_collection(client, enrollments, |r: EnrollmentsResponse| {
            r.enrollments
        })
        .await?,
        demographics: fetch_collection(client, demographics, |r: DemographicsListResponse| {
            r.demographics
        })
        .await?,
    };

    let payload = N::normalize(raw)?;
    info!(
        provider,
        orgs = payload.orgs.len(),
        users = payload.users.len(),
        classes = payload.classes.len(),
        enrollments = payload.enrollments.len(),
        "Full sync completed successfully"
    );
    Ok(payload)
}

#[cfg(test)]
mod tests;
