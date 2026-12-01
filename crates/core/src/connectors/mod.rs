pub mod infinite_campus;
pub mod oneroster_client;
pub mod oneroster_csv;
pub mod powerschool;
pub mod skyward;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::de::DeserializeOwned;
use tracing::info;

use crate::error::Result;
use crate::models::{
    academic_session::AcademicSession, class::Class, common::Status, course::Course,
    demographics::Demographics, enrollment::Enrollment, org::Org, sync::CollectionScope,
    user::User,
};
use crate::webhooks::models::EntityType;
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
    /// Which collections this payload holds completely, so that a record
    /// missing from them has left the source. Empty by default: a payload
    /// nobody vouched for marks nothing absent.
    pub snapshot: SnapshotScope,
}

/// What a payload holds of each collection, for absence marking
/// (`formal/tla/RosterAbsenceSweep.tla`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SnapshotScope {
    complete: BTreeSet<EntityType>,
    /// Records the source sent that a normalizer kept out of the payload
    /// (Skyward's nameless users and what references them). They are still
    /// in the source, so they count as listed: a record is never marked
    /// `tobedeleted` for failing to map.
    withheld: BTreeMap<EntityType, BTreeSet<String>>,
}

impl SnapshotScope {
    /// Every collection complete: a full REST fetch, which returns every
    /// page of every collection or fails.
    pub fn all_complete(mut self) -> Self {
        self.complete.extend(EntityType::ALL);
        self
    }

    /// Mark one collection complete (a CSV file the manifest declares bulk).
    pub fn set_complete(&mut self, collection: EntityType) {
        self.complete.insert(collection);
    }

    /// How much of `collection` the payload holds.
    pub fn scope(&self, collection: &EntityType) -> CollectionScope {
        if self.complete.contains(collection) {
            CollectionScope::Bulk
        } else {
            CollectionScope::Partial
        }
    }

    /// Record that the source sent `sourced_id` but the payload leaves it out.
    pub fn withhold(&mut self, collection: EntityType, sourced_id: &str) {
        self.withheld
            .entry(collection)
            .or_default()
            .insert(sourced_id.to_string());
    }

    /// The withheld records of `collection`.
    pub fn withheld(&self, collection: &EntityType) -> impl Iterator<Item = &str> {
        self.withheld
            .get(collection)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }
}

/// Every record of one collection in a payload, as (sourcedId, status).
macro_rules! id_status {
    ($rows:expr) => {
        $rows
            .iter()
            .map(|r| (r.sourced_id.as_str(), &r.status))
            .collect()
    };
}

impl SyncPayload {
    /// Every record of `collection` this payload carries, as
    /// (sourcedId, status), in payload order.
    pub fn records(&self, collection: &EntityType) -> Vec<(&str, &Status)> {
        match collection {
            EntityType::Org => id_status!(self.orgs),
            EntityType::AcademicSession => id_status!(self.academic_sessions),
            EntityType::User => id_status!(self.users),
            EntityType::Course => id_status!(self.courses),
            EntityType::Class => id_status!(self.classes),
            EntityType::Enrollment => id_status!(self.enrollments),
            EntityType::Demographics => id_status!(self.demographics),
        }
    }

    /// Every sourcedId the source listed for `collection`: the records the
    /// payload carries plus the ones a normalizer withheld.
    pub fn listed(&self, collection: &EntityType) -> HashSet<String> {
        self.records(collection)
            .into_iter()
            .map(|(id, _)| id)
            .chain(self.snapshot.withheld(collection))
            .map(str::to_string)
            .collect()
    }

    /// How many records of `collection` the payload has `active`.
    pub fn kept_active(&self, collection: &EntityType) -> u64 {
        self.records(collection)
            .into_iter()
            .filter(|(_, status)| **status == Status::Active)
            .count() as u64
    }

    /// Remove the given users together with every record that points at
    /// them: their enrollments, their demographics row, and their place in
    /// other users' `agents`.
    ///
    /// A mapper that drops a user must drop its dependents too. Enrollments
    /// and demographics carry a foreign key to `users`, so a single orphaned
    /// enrollment fails the whole persist -- every sync, until the SIS record
    /// is fixed. What it removes is withheld, not gone: the source still
    /// has it, so it is never marked absent.
    pub fn without_users(mut self, dropped: &BTreeSet<String>) -> Self {
        if dropped.is_empty() {
            return self;
        }
        let snapshot = &mut self.snapshot;
        // Every dropped id, whether or not it is still in `users`: a
        // normalizer may have filtered the user out already.
        for id in dropped {
            snapshot.withhold(EntityType::User, id);
        }
        self.users.retain(|u| !dropped.contains(&u.sourced_id));
        for user in &mut self.users {
            user.agents.retain(|a| !dropped.contains(a));
        }
        self.enrollments.retain(|e| {
            let keep = !dropped.contains(&e.user);
            if !keep {
                snapshot.withhold(EntityType::Enrollment, &e.sourced_id);
            }
            keep
        });
        self.demographics.retain(|d| {
            let keep = !dropped.contains(&d.sourced_id);
            if !keep {
                snapshot.withhold(EntityType::Demographics, &d.sourced_id);
            }
            keep
        });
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

/// The provider-specific half of a OneRoster REST sync: how records, exactly
/// as the SIS sent them, are cleaned up before they are persisted.
///
/// Every per-collection rule must map a sourcedId and every reference to it
/// through the same function, so references still resolve afterwards.
pub trait RosterNormalizer: Sized {
    fn normalize_orgs(orgs: Vec<Org>) -> Vec<Org>;
    fn normalize_academic_sessions(sessions: Vec<AcademicSession>) -> Vec<AcademicSession>;
    fn normalize_users(users: Vec<User>) -> Vec<User>;
    fn normalize_courses(courses: Vec<Course>) -> Vec<Course>;
    fn normalize_classes(classes: Vec<Class>) -> Vec<Class>;
    fn normalize_enrollments(enrollments: Vec<Enrollment>) -> Vec<Enrollment>;
    fn normalize_demographics(demographics: Vec<Demographics>) -> Vec<Demographics>;

    /// Normalize a whole raw payload. Whole rather than per collection so a
    /// rule that removes or refuses records can see the entire roster.
    fn normalize(raw: SyncPayload) -> Result<SyncPayload> {
        Ok(normalize_each::<Self>(raw))
    }
}

/// Apply a normalizer's per-collection rules to every collection.
pub fn normalize_each<N: RosterNormalizer>(raw: SyncPayload) -> SyncPayload {
    SyncPayload {
        orgs: N::normalize_orgs(raw.orgs),
        academic_sessions: N::normalize_academic_sessions(raw.academic_sessions),
        users: N::normalize_users(raw.users),
        courses: N::normalize_courses(raw.courses),
        classes: N::normalize_classes(raw.classes),
        enrollments: N::normalize_enrollments(raw.enrollments),
        demographics: N::normalize_demographics(raw.demographics),
        snapshot: raw.snapshot,
    }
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
/// request fails the whole sync, so a partial roster is never returned --
/// which is what lets the payload vouch for every collection as complete.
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
        enrollments: fetch_collection(client, enrollments, |r: EnrollmentsResponse| r.enrollments)
            .await?,
        demographics: fetch_collection(client, demographics, |r: DemographicsListResponse| {
            r.demographics
        })
        .await?,
        snapshot: SnapshotScope::default(),
    };

    let mut payload = N::normalize(raw)?;
    payload.snapshot = std::mem::take(&mut payload.snapshot).all_complete();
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
