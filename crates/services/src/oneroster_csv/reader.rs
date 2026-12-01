//! OneRoster CSV reader — imports a directory of CSV files into a `SyncPayload`.

use std::path::Path;

use chrono::{DateTime, Utc};

use chalk_model::error::{ChalkError, Result};
use chalk_model::models::sync::CollectionScope;
use chalk_model::models::sync::{SnapshotScope, SyncPayload};
use chalk_model::webhooks::models::EntityType;

use super::manifest::{Manifest, ProcessingMode};
use super::rows::{
    AcademicSessionCsvRow, ClassCsvRow, CourseCsvRow, DemographicsCsvRow, EnrollmentCsvRow,
    OrgCsvRow, RowContext, UserCsvRow,
};

/// The bundle file each collection is read from.
pub fn collection_file(collection: &EntityType) -> &'static str {
    match collection {
        EntityType::Org => "orgs.csv",
        EntityType::AcademicSession => "academicSessions.csv",
        EntityType::User => "users.csv",
        EntityType::Course => "courses.csv",
        EntityType::Class => "classes.csv",
        EntityType::Enrollment => "enrollments.csv",
        EntityType::Demographics => "demographics.csv",
    }
}

/// How much of its collection a bundle file holds, for absence marking:
/// all of it only when the manifest declares the file `bulk`. A bundle
/// without a manifest is read as bulk, but nothing in it says its files are
/// whole, so it never marks a record absent.
pub fn file_scope(manifest: &Manifest, filename: &str) -> CollectionScope {
    match manifest.present.then(|| manifest.mode(filename)).flatten() {
        Some(ProcessingMode::Bulk) => CollectionScope::Bulk,
        _ => CollectionScope::Partial,
    }
}

/// Read a complete OneRoster CSV import from the given directory.
///
/// If a manifest.csv is present it is authoritative: only files it lists as
/// `bulk` or `delta` are read, even if it lists none. Without a manifest,
/// every recognized CSV file found in the directory is read, as bulk. The
/// payload vouches for a collection as complete only per [`file_scope`].
pub fn read_oneroster_csv(dir: &Path) -> Result<SyncPayload> {
    if !dir.is_dir() {
        return Err(ChalkError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("directory not found: {}", dir.display()),
        )));
    }

    let manifest = Manifest::from_dir(dir)?;
    let m = &manifest;

    let mut snapshot = SnapshotScope::default();
    for collection in EntityType::ALL {
        if file_scope(m, collection_file(&collection)).marks_absences() {
            snapshot.set_complete(collection);
        }
    }

    use EntityType as E;
    Ok(SyncPayload {
        orgs: read_file(dir, m, E::Org, OrgCsvRow::to_model)?,
        academic_sessions: read_file(dir, m, E::AcademicSession, AcademicSessionCsvRow::to_model)?,
        users: read_file(dir, m, E::User, UserCsvRow::to_model)?,
        courses: read_file(dir, m, E::Course, CourseCsvRow::to_model)?,
        classes: read_file(dir, m, E::Class, ClassCsvRow::to_model)?,
        enrollments: read_file(dir, m, E::Enrollment, EnrollmentCsvRow::to_model)?,
        demographics: read_file(dir, m, E::Demographics, DemographicsCsvRow::to_model)?,
        snapshot,
    })
}

/// Whether `filename` is part of the bundle and, if so, the mode its rows are
/// read in (`None` inside: no manifest, read as bulk).
pub fn bundle_mode(
    manifest: &Manifest,
    dir: &Path,
    filename: &str,
) -> Option<Option<ProcessingMode>> {
    if manifest.present {
        manifest.mode(filename).filter(|m| m.is_read()).map(Some)
    } else {
        dir.join(filename).exists().then_some(None)
    }
}

/// The file's modification time: what a blank `dateLastModified` in a bulk
/// file reads as. Deterministic for an unchanged bundle, unlike "now".
fn modified_time(path: &Path) -> DateTime<Utc> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(|_| Utc::now())
}

/// Read and convert one entity file, or nothing when the bundle omits it.
/// A row that does not convert fails the read, naming the file and record.
fn read_file<R, T>(
    dir: &Path,
    manifest: &Manifest,
    collection: EntityType,
    convert: fn(&R, &RowContext) -> Result<T>,
) -> Result<Vec<T>>
where
    R: serde::de::DeserializeOwned,
{
    let filename = collection_file(&collection);
    let Some(mode) = bundle_mode(manifest, dir, filename) else {
        return Ok(Vec::new());
    };
    let path = dir.join(filename);
    let ctx = RowContext {
        mode,
        default_modified: modified_time(&path),
    };
    read_csv::<R>(&path)?
        .iter()
        .enumerate()
        .map(|(i, row)| {
            convert(row, &ctx)
                .map_err(|e| ChalkError::Serialization(format!("{filename} record {}: {e}", i + 1)))
        })
        .collect()
}

fn read_csv<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    let mut rdr =
        csv::Reader::from_path(path).map_err(|e| ChalkError::Io(std::io::Error::other(e)))?;

    let mut rows = Vec::new();
    for result in rdr.deserialize() {
        let row: T = result.map_err(|e| {
            ChalkError::Serialization(format!("CSV parse error in {}: {e}", path.display()))
        })?;
        rows.push(row);
    }

    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oneroster_csv::writer::write_oneroster_csv;
    use chalk_model::models::{
        academic_session::AcademicSession,
        class::Class,
        common::*,
        course::Course,
        demographics::Demographics,
        enrollment::Enrollment,
        org::Org,
        user::{User, UserIdentifier},
    };
    use chrono::{NaiveDate, TimeZone, Utc};

    fn sample_datetime() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap()
    }

    fn full_payload() -> SyncPayload {
        SyncPayload {
            orgs: vec![Org {
                sourced_id: "org-001".to_string(),
                status: Status::Active,
                date_last_modified: sample_datetime(),
                metadata: None,
                name: "Springfield District".to_string(),
                org_type: OrgType::District,
                identifier: Some("SSD001".to_string()),
                parent: None,
                children: vec!["org-002".to_string()],
            }],
            academic_sessions: vec![AcademicSession {
                sourced_id: "term-001".to_string(),
                status: Status::Active,
                date_last_modified: sample_datetime(),
                metadata: None,
                title: "Fall 2025".to_string(),
                start_date: NaiveDate::from_ymd_opt(2025, 8, 15).unwrap(),
                end_date: NaiveDate::from_ymd_opt(2025, 12, 20).unwrap(),
                session_type: SessionType::Term,
                parent: None,
                school_year: "2025".to_string(),
                children: vec![],
            }],
            users: vec![User {
                sourced_id: "user-001".to_string(),
                status: Status::Active,
                date_last_modified: sample_datetime(),
                metadata: None,
                username: "jdoe".to_string(),
                user_ids: vec![UserIdentifier {
                    type_: "LDAP".to_string(),
                    identifier: "jdoe@example.com".to_string(),
                }],
                enabled_user: true,
                given_name: "John".to_string(),
                family_name: "Doe".to_string(),
                middle_name: Some("M".to_string()),
                role: RoleType::Student,
                identifier: Some("STU001".to_string()),
                email: Some("jdoe@example.com".to_string()),
                sms: None,
                phone: None,
                agents: vec!["parent-001".to_string()],
                orgs: vec!["org-001".to_string()],
                grades: vec!["09".to_string()],
            }],
            courses: vec![Course {
                sourced_id: "course-001".to_string(),
                status: Status::Active,
                date_last_modified: sample_datetime(),
                metadata: None,
                title: "Algebra I".to_string(),
                school_year: Some("2025".to_string()),
                course_code: Some("ALG1".to_string()),
                grades: vec!["09".to_string()],
                subjects: vec!["Mathematics".to_string()],
                org: "org-001".to_string(),
            }],
            classes: vec![Class {
                sourced_id: "class-001".to_string(),
                status: Status::Active,
                date_last_modified: sample_datetime(),
                metadata: None,
                title: "Algebra I - Period 1".to_string(),
                class_code: Some("ALG1-P1".to_string()),
                class_type: ClassType::Scheduled,
                location: Some("Room 101".to_string()),
                grades: vec!["09".to_string()],
                subjects: vec!["Mathematics".to_string()],
                course: "course-001".to_string(),
                school: "org-002".to_string(),
                terms: vec!["term-001".to_string()],
                periods: vec!["1".to_string()],
            }],
            enrollments: vec![Enrollment {
                sourced_id: "enr-001".to_string(),
                status: Status::Active,
                date_last_modified: sample_datetime(),
                metadata: None,
                user: "user-001".to_string(),
                class: "class-001".to_string(),
                school: "org-002".to_string(),
                role: EnrollmentRole::Student,
                primary: Some(true),
                begin_date: Some(NaiveDate::from_ymd_opt(2025, 8, 15).unwrap()),
                end_date: Some(NaiveDate::from_ymd_opt(2026, 6, 1).unwrap()),
            }],
            demographics: vec![Demographics {
                sourced_id: "user-001".to_string(),
                status: Status::Active,
                date_last_modified: sample_datetime(),
                metadata: None,
                birth_date: Some(NaiveDate::from_ymd_opt(2009, 3, 15).unwrap()),
                sex: Some(Sex::Male),
                american_indian_or_alaska_native: Some(false),
                asian: Some(false),
                black_or_african_american: Some(false),
                native_hawaiian_or_other_pacific_islander: Some(false),
                white: Some(true),
                demographic_race_two_or_more_races: Some(false),
                hispanic_or_latino_ethnicity: Some(false),
                country_of_birth_code: Some("US".to_string()),
                state_of_birth_abbreviation: Some("IL".to_string()),
                city_of_birth: Some("Springfield".to_string()),
                public_school_residence_status: None,
            }],
            snapshot: Default::default(),
        }
    }

    #[test]
    fn test_full_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let original = full_payload();
        write_oneroster_csv(&original, dir.path()).unwrap();
        let loaded = read_oneroster_csv(dir.path()).unwrap();

        assert_eq!(loaded.orgs, original.orgs);
        assert_eq!(loaded.academic_sessions, original.academic_sessions);
        assert_eq!(loaded.users, original.users);
        assert_eq!(loaded.courses, original.courses);
        assert_eq!(loaded.classes, original.classes);
        assert_eq!(loaded.enrollments, original.enrollments);
        assert_eq!(loaded.demographics, original.demographics);
    }

    #[test]
    fn test_read_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let payload = read_oneroster_csv(dir.path()).unwrap();
        assert!(payload.orgs.is_empty());
        assert!(payload.users.is_empty());
        assert!(payload.courses.is_empty());
        assert!(payload.classes.is_empty());
        assert!(payload.enrollments.is_empty());
        assert!(payload.academic_sessions.is_empty());
        assert!(payload.demographics.is_empty());
    }

    #[test]
    fn test_read_nonexistent_dir() {
        let result = read_oneroster_csv(Path::new("/nonexistent/path"));
        assert!(result.is_err());
    }

    #[test]
    fn test_read_partial_export() {
        let dir = tempfile::tempdir().unwrap();
        let payload = SyncPayload {
            orgs: full_payload().orgs,
            users: full_payload().users,
            ..Default::default()
        };
        write_oneroster_csv(&payload, dir.path()).unwrap();

        let loaded = read_oneroster_csv(dir.path()).unwrap();
        assert_eq!(loaded.orgs.len(), 1);
        assert_eq!(loaded.users.len(), 1);
        assert!(loaded.courses.is_empty());
        assert!(loaded.classes.is_empty());
        assert!(loaded.enrollments.is_empty());
    }

    #[test]
    fn test_round_trip_multiple_records() {
        let dir = tempfile::tempdir().unwrap();
        let mut payload = full_payload();
        payload.users.push(User {
            sourced_id: "user-002".to_string(),
            status: Status::ToBeDeleted,
            date_last_modified: sample_datetime(),
            metadata: None,
            username: "asmith".to_string(),
            user_ids: vec![],
            enabled_user: false,
            given_name: "Alice".to_string(),
            family_name: "Smith".to_string(),
            middle_name: None,
            role: RoleType::Teacher,
            identifier: None,
            email: None,
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["org-001".to_string(), "org-002".to_string()],
            grades: vec![],
        });

        write_oneroster_csv(&payload, dir.path()).unwrap();
        let loaded = read_oneroster_csv(dir.path()).unwrap();
        assert_eq!(loaded.users.len(), 2);
        assert_eq!(loaded.users[1].sourced_id, "user-002");
        assert_eq!(loaded.users[1].status, Status::ToBeDeleted);
        assert!(loaded.users[1].middle_name.is_none());
        assert!(loaded.users[1].email.is_none());
        assert_eq!(loaded.users[1].orgs.len(), 2);
    }

    #[test]
    fn test_round_trip_without_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let original = full_payload();
        write_oneroster_csv(&original, dir.path()).unwrap();

        // Remove manifest to test fallback behavior
        std::fs::remove_file(dir.path().join("manifest.csv")).unwrap();

        let loaded = read_oneroster_csv(dir.path()).unwrap();
        assert_eq!(loaded.orgs, original.orgs);
        assert_eq!(loaded.users, original.users);
    }

    // -- Bundle semantics (OneRosterCsvBundle) --

    use crate::oneroster_csv::manifest::{ProcessingMode, BUNDLE_FILES};
    use crate::oneroster_csv::rows::requires_row_meta;

    /// Regression (NoStaleRead): exporting an empty roster over an earlier
    /// export wrote a manifest listing no files, which the reader took for
    /// "no manifest" -- and imported every stale CSV in the directory.
    #[test]
    fn an_empty_export_over_an_old_one_reads_back_empty() {
        let dir = tempfile::tempdir().unwrap();
        write_oneroster_csv(&full_payload(), dir.path()).unwrap();
        write_oneroster_csv(&SyncPayload::default(), dir.path()).unwrap();
        assert!(
            dir.path().join("users.csv").exists(),
            "stale file still there"
        );

        let loaded = read_oneroster_csv(dir.path()).unwrap();
        assert!(loaded.users.is_empty() && loaded.orgs.is_empty());
    }

    #[test]
    fn a_smaller_export_over_a_larger_one_reads_back_only_itself() {
        let dir = tempfile::tempdir().unwrap();
        write_oneroster_csv(&full_payload(), dir.path()).unwrap();
        let orgs_only = SyncPayload {
            orgs: full_payload().orgs,
            ..Default::default()
        };
        write_oneroster_csv(&orgs_only, dir.path()).unwrap();
        let loaded = read_oneroster_csv(dir.path()).unwrap();
        assert_eq!(loaded.orgs.len(), 1);
        assert!(loaded.users.is_empty() && loaded.enrollments.is_empty());
    }

    /// Regression: a typo'd processing mode was read as `absent`, silently
    /// skipping the file.
    #[test]
    fn a_manifest_mode_that_is_not_a_mode_fails_the_read() {
        let dir = tempfile::tempdir().unwrap();
        write_oneroster_csv(&full_payload(), dir.path()).unwrap();
        std::fs::write(
            dir.path().join("manifest.csv"),
            "propertyName,value\nfile.orgs,bulk\nfile.users,blk\n",
        )
        .unwrap();
        let err = read_oneroster_csv(dir.path()).unwrap_err();
        assert!(err.to_string().contains("file.users"), "{err}");
    }

    /// A vendor bulk bundle: standard headers, blank status and
    /// dateLastModified, a UTF-8 BOM, extra standard columns.
    #[test]
    fn a_standard_vendor_bulk_bundle_imports() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("manifest.csv"),
            "propertyName,value\nmanifest.version,1.0\nfile.orgs,bulk\nfile.enrollments,bulk\nfile.users,absent\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("orgs.csv"),
            "\u{feff}sourcedId,status,dateLastModified,name,type,identifier,parentSourcedId\nd1,,,District,district,,\ns1,,,School,school,S1,d1\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("enrollments.csv"),
            "sourcedId,status,dateLastModified,classSourcedId,schoolSourcedId,userSourcedId,role,primary,beginDate,endDate\ne1,,,c1,s1,u1,teacher,true,,\n",
        )
        .unwrap();
        let loaded = read_oneroster_csv(dir.path()).unwrap();
        assert_eq!(loaded.orgs.len(), 2);
        assert_eq!(loaded.orgs[0].sourced_id, "d1");
        assert_eq!(loaded.orgs[1].parent.as_deref(), Some("d1"));
        assert_eq!(loaded.orgs[0].status, Status::Active);
        assert_eq!(loaded.enrollments[0].primary, Some(true));
    }

    #[test]
    fn a_delta_row_without_metadata_fails_naming_file_and_record() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("manifest.csv"),
            "propertyName,value\nfile.orgs,delta\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("orgs.csv"),
            "sourcedId,status,dateLastModified,name,type\ns1,tobedeleted,2025-01-15T12:00:00Z,School,school\ns2,,,Other,school\n",
        )
        .unwrap();
        let err = read_oneroster_csv(dir.path()).unwrap_err();
        assert!(err.to_string().contains("orgs.csv record 2"), "{err}");
    }

    #[test]
    fn conforms_to_tla_oneroster_csv_bundle() {
        let spec = chalk_formal::Spec::load("OneRosterCsvBundle");
        spec.assert_strings("BundleFiles", BUNDLE_FILES);
        spec.assert_strings("Modes", ProcessingMode::ALL.map(ProcessingMode::as_str));
        spec.assert_predicate(
            "ReadModes",
            ProcessingMode::ALL,
            |m| m.as_str(),
            |m| m.is_read(),
        );
        spec.assert_predicate(
            "MetaRequiredModes",
            ProcessingMode::ALL,
            |m| m.as_str(),
            |m| requires_row_meta(Some(*m)),
        );
        let no_manifest_like: Vec<&str> = ProcessingMode::ALL
            .into_iter()
            .filter(|m| m.is_read() && requires_row_meta(Some(*m)) == requires_row_meta(None))
            .map(ProcessingMode::as_str)
            .collect();
        assert_eq!(
            no_manifest_like,
            vec![spec.value("NoManifestMode").to_string().trim_matches('"')]
        );

        // What the writer puts in the manifest for a written / unwritten file.
        let dir = tempfile::tempdir().unwrap();
        let orgs_only = SyncPayload {
            orgs: full_payload().orgs,
            ..Default::default()
        };
        write_oneroster_csv(&orgs_only, dir.path()).unwrap();
        let manifest = Manifest::from_dir(dir.path()).unwrap();
        spec.assert_value("WrittenMode", manifest.mode("orgs.csv").unwrap().as_str());
        spec.assert_value(
            "UnwrittenMode",
            manifest.mode("users.csv").unwrap().as_str(),
        );

        // Which files vouch for their whole collection.
        spec.assert_predicate(
            "CompleteModes",
            ProcessingMode::ALL,
            |m| m.as_str(),
            |m| {
                let declared = Manifest {
                    present: true,
                    files: [("users.csv".to_string(), *m)].into(),
                    ..Manifest::default()
                };
                file_scope(&declared, "users.csv").marks_absences()
            },
        );
        spec.assert_value(
            "NoManifestComplete",
            file_scope(&Manifest::default(), "users.csv").marks_absences(),
        );
        // ...and the reader applies it: Chalk's export vouches for what it
        // wrote and nothing else.
        let back = read_oneroster_csv(dir.path()).unwrap();
        for collection in chalk_model::webhooks::models::EntityType::ALL {
            let written = collection_file(&collection) == "orgs.csv";
            assert_eq!(
                back.snapshot.scope(&collection).marks_absences(),
                written,
                "{collection:?}"
            );
        }

        // Header forms: the writer's, and both forms the reader accepts.
        let header = std::fs::read_to_string(dir.path().join("orgs.csv")).unwrap();
        let written_form = if header.contains("parentSourcedId") {
            "oneroster"
        } else {
            "chalk"
        };
        spec.assert_value("WrittenHeaderForm", written_form);
        let forms = [
            (
                "oneroster",
                "sourcedId,name,type,parentSourcedId\ns1,S,school,d1\n",
            ),
            (
                "chalk",
                "sourcedId,name,type,parent,children\ns1,S,school,d1,\n",
            ),
        ];
        spec.assert_predicate(
            "HeaderForms",
            forms,
            |(n, _)| *n,
            |(_, body)| {
                let d = tempfile::tempdir().unwrap();
                std::fs::write(d.path().join("orgs.csv"), body).unwrap();
                read_oneroster_csv(d.path())
                    .is_ok_and(|p| p.orgs.len() == 1 && p.orgs[0].parent.as_deref() == Some("d1"))
            },
        );
    }
}
