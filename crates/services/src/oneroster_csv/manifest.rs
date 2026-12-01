//! OneRoster 1.1 manifest.csv parsing.
//!
//! The manifest file lists which CSV files are present in a bulk data export
//! and whether they use `bulk` or `delta` processing mode.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use chalk_model::error::{ChalkError, Result};

/// Every entity file a Chalk bundle can carry, in the order they are written.
pub const BUNDLE_FILES: [&str; 7] = [
    "orgs.csv",
    "academicSessions.csv",
    "users.csv",
    "courses.csv",
    "classes.csv",
    "enrollments.csv",
    "demographics.csv",
];

/// Processing mode for a file listed in the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProcessingMode {
    Bulk,
    Delta,
    Absent,
}

impl ProcessingMode {
    pub const ALL: [ProcessingMode; 3] = [Self::Bulk, Self::Delta, Self::Absent];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bulk => "bulk",
            Self::Delta => "delta",
            Self::Absent => "absent",
        }
    }

    /// Parse a manifest value. Whitespace and case are forgiven; anything
    /// that is not a mode is not, because reading a typo as `absent` skips
    /// the file silently and imports a roster with, say, no users.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str().eq_ignore_ascii_case(value))
    }

    /// Whether a file in this mode is read.
    pub fn is_read(self) -> bool {
        matches!(self, Self::Bulk | Self::Delta)
    }
}

/// A parsed manifest.csv entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    #[serde(rename = "propertyName")]
    pub property_name: String,
    pub value: String,
}

/// Parsed manifest with convenient file lookup.
#[derive(Debug, Default)]
pub struct Manifest {
    /// Whether the directory had a manifest.csv at all. A manifest that is
    /// present is authoritative even when it lists no files: falling back to
    /// "read every CSV in the directory" would pick up stale files an export
    /// deliberately did not write.
    pub present: bool,
    /// Map of filename (e.g. "orgs.csv") to processing mode.
    pub files: HashMap<String, ProcessingMode>,
    /// OneRoster manifest version if present.
    pub manifest_version: Option<String>,
    /// OneRoster version if present.
    pub oneroster_version: Option<String>,
}

impl Manifest {
    /// Parse a manifest.csv file from the given directory.
    pub fn from_dir(dir: &Path) -> Result<Self> {
        let manifest_path = dir.join("manifest.csv");
        if !manifest_path.exists() {
            return Ok(Self::default());
        }

        let mut rdr = csv::Reader::from_path(&manifest_path)
            .map_err(|e| ChalkError::Io(std::io::Error::other(e)))?;

        let mut manifest = Manifest {
            present: true,
            ..Manifest::default()
        };

        for result in rdr.deserialize() {
            let entry: ManifestEntry = result
                .map_err(|e| ChalkError::Serialization(format!("manifest.csv parse error: {e}")))?;

            match entry.property_name.as_str() {
                "manifest.version" => {
                    manifest.manifest_version = Some(entry.value);
                }
                "oneroster.version" => {
                    manifest.oneroster_version = Some(entry.value);
                }
                name if name.starts_with("file.") => {
                    // e.g. "file.orgs" -> "orgs.csv"
                    let file_key = name.strip_prefix("file.").unwrap_or(name);
                    let filename = format!("{file_key}.csv");
                    let mode = ProcessingMode::parse(&entry.value).ok_or_else(|| {
                        ChalkError::Serialization(format!(
                            "manifest.csv: {name} has processing mode {:?}; \
                             expected bulk, delta or absent",
                            entry.value
                        ))
                    })?;
                    manifest.files.insert(filename, mode);
                }
                _ => {} // ignore unknown properties
            }
        }

        Ok(manifest)
    }

    /// Check if a given CSV file is present and in bulk or delta mode.
    pub fn is_file_present(&self, filename: &str) -> bool {
        self.mode(filename).is_some_and(ProcessingMode::is_read)
    }

    /// The mode the manifest gives a file, if it lists it.
    pub fn mode(&self, filename: &str) -> Option<ProcessingMode> {
        self.files.get(filename).copied()
    }

    /// Write a manifest.csv file to the given directory: `files` as `bulk`,
    /// and every other [`BUNDLE_FILES`] entry as `absent`, so a reader never
    /// mistakes a stale file left in the directory for part of this export.
    pub fn write_to_dir(dir: &Path, files: &[&str]) -> Result<()> {
        let manifest_path = dir.join("manifest.csv");
        let mut wtr = csv::Writer::from_path(&manifest_path)
            .map_err(|e| ChalkError::Io(std::io::Error::other(e)))?;

        wtr.serialize(ManifestEntry {
            property_name: "manifest.version".to_string(),
            value: "1.0".to_string(),
        })
        .map_err(|e| ChalkError::Serialization(format!("manifest write error: {e}")))?;

        wtr.serialize(ManifestEntry {
            property_name: "oneroster.version".to_string(),
            value: "1.1".to_string(),
        })
        .map_err(|e| ChalkError::Serialization(format!("manifest write error: {e}")))?;

        let absent = BUNDLE_FILES.iter().filter(|f| !files.contains(f));
        let entries = files
            .iter()
            .map(|f| (*f, ProcessingMode::Bulk))
            .chain(absent.map(|f| (*f, ProcessingMode::Absent)));
        for (file, mode) in entries {
            let name = file.strip_suffix(".csv").unwrap_or(file);
            wtr.serialize(ManifestEntry {
                property_name: format!("file.{name}"),
                value: mode.as_str().to_string(),
            })
            .map_err(|e| ChalkError::Serialization(format!("manifest write error: {e}")))?;
        }

        wtr.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn create_temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn test_manifest_missing_file_returns_default() {
        let dir = create_temp_dir();
        let manifest = Manifest::from_dir(dir.path()).unwrap();
        assert!(manifest.files.is_empty());
        assert!(manifest.manifest_version.is_none());
    }

    #[test]
    fn test_manifest_round_trip() {
        let dir = create_temp_dir();
        let files = vec![
            "orgs.csv",
            "users.csv",
            "courses.csv",
            "classes.csv",
            "enrollments.csv",
            "academicSessions.csv",
            "demographics.csv",
        ];
        Manifest::write_to_dir(dir.path(), &files).unwrap();

        let manifest = Manifest::from_dir(dir.path()).unwrap();
        assert_eq!(manifest.manifest_version, Some("1.0".to_string()));
        assert_eq!(manifest.oneroster_version, Some("1.1".to_string()));
        assert!(manifest.is_file_present("orgs.csv"));
        assert!(manifest.is_file_present("users.csv"));
        assert!(manifest.is_file_present("courses.csv"));
        assert!(manifest.is_file_present("classes.csv"));
        assert!(manifest.is_file_present("enrollments.csv"));
        assert!(manifest.is_file_present("academicSessions.csv"));
        assert!(manifest.is_file_present("demographics.csv"));
        assert!(!manifest.is_file_present("nonexistent.csv"));
    }

    #[test]
    fn test_manifest_custom_content() {
        let dir = create_temp_dir();
        let content = "propertyName,value\nmanifest.version,1.0\noneroster.version,1.1\nfile.orgs,bulk\nfile.users,delta\nfile.classes,absent\n";
        fs::write(dir.path().join("manifest.csv"), content).unwrap();

        let manifest = Manifest::from_dir(dir.path()).unwrap();
        assert_eq!(manifest.files.get("orgs.csv"), Some(&ProcessingMode::Bulk));
        assert_eq!(
            manifest.files.get("users.csv"),
            Some(&ProcessingMode::Delta)
        );
        assert_eq!(
            manifest.files.get("classes.csv"),
            Some(&ProcessingMode::Absent)
        );
        assert!(manifest.is_file_present("orgs.csv"));
        assert!(manifest.is_file_present("users.csv"));
        assert!(!manifest.is_file_present("classes.csv")); // absent
    }

    #[test]
    fn test_manifest_is_file_present() {
        let mut manifest = Manifest::default();
        manifest
            .files
            .insert("orgs.csv".to_string(), ProcessingMode::Bulk);
        manifest
            .files
            .insert("users.csv".to_string(), ProcessingMode::Delta);
        manifest
            .files
            .insert("classes.csv".to_string(), ProcessingMode::Absent);

        assert!(manifest.is_file_present("orgs.csv"));
        assert!(manifest.is_file_present("users.csv"));
        assert!(!manifest.is_file_present("classes.csv"));
        assert!(!manifest.is_file_present("nonexistent.csv"));
    }

    #[test]
    fn mode_values_forgive_case_and_whitespace_but_not_typos() {
        assert_eq!(ProcessingMode::parse(" Bulk "), Some(ProcessingMode::Bulk));
        assert_eq!(ProcessingMode::parse("DELTA"), Some(ProcessingMode::Delta));
        assert_eq!(
            ProcessingMode::parse("absent"),
            Some(ProcessingMode::Absent)
        );
        assert_eq!(ProcessingMode::parse("blk"), None);
        assert_eq!(ProcessingMode::parse(""), None);
    }

    #[test]
    fn a_present_manifest_listing_nothing_is_still_present() {
        let dir = create_temp_dir();
        fs::write(
            dir.path().join("manifest.csv"),
            "propertyName,value\nmanifest.version,1.0\n",
        )
        .unwrap();
        let manifest = Manifest::from_dir(dir.path()).unwrap();
        assert!(manifest.present);
        assert!(manifest.files.is_empty());
        assert!(
            !Manifest::from_dir(create_temp_dir().path())
                .unwrap()
                .present
        );
    }
}
