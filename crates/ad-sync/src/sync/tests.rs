//! Directory sync engine tests against an in-memory directory and a real
//! sqlite-memory repository: the plans of formal/tla/AdAccountLifecycle.tla
//! run end to end, including their partial failures, the role groups, name
//! allocation (AdUsernameAllocation) and the run claim (DirectorySyncRun).
//!
//! The in-memory directory speaks either server's schema: it stores what
//! the flavour's own request builders produce (the add, the lock and unlock
//! replaces) and refuses what that server would (a groupOfNames without a
//! member, a lock attribute its schema lacks). Every lifecycle test runs
//! once per flavour (`for_both_directories!`); the OpenLDAP-only rules and
//! the unchanged Active Directory operations have tests of their own.

use super::*;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use chalk_core::config::{
    AdConnectionConfig, AdGroupConfig, AdOuMappingConfig, AdPasswordConfig, AdSyncOptions,
    DirectoryKind,
};
use chalk_core::db::repository::{
    AdSyncRunRepository, AdSyncStateRepository, DemographicsRepository, OrgRepository,
    UserRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::ad_sync::{AdSyncRunStatus, ABANDONED_RUN_DETAILS};
use chalk_core::models::common::OrgType;
use chalk_core::models::demographics::Demographics;
use chalk_core::models::org::Org;
use chrono::{NaiveDate, TimeZone};

use crate::flavor::{
    encode_unicode_pwd, password_salt, ssha_matches, Attrs, DirectoryFlavor, LockSupport,
    PasswordEncoding, PPOLICY_CONTROL_OID,
};
use crate::ou::split_rdn;

use DirectoryKind::{ActiveDirectory, OpenLdap};

// ---------------------------------------------------------------------------
// An in-memory directory with the server's addressing and schema rules
// ---------------------------------------------------------------------------

/// The member refint leaves in a groupOfNames when it deletes the last one
/// (`olcRefintNothing`, which docs/ad-sync.md has the operator set).
const REFINT_NOTHING: &str = "cn=refint-nothing";

#[derive(Debug, Clone)]
struct Entry {
    dn: String,
    login: String,
    /// Whether the flavour reads the lock attribute as unlocked.
    enabled: bool,
    /// The password attribute's stored value.
    password: Vec<u8>,
    attrs: BTreeMap<String, Vec<String>>,
}

#[derive(Default)]
struct DirState {
    /// normalized DN -> entry
    entries: BTreeMap<String, Entry>,
    ous: BTreeSet<String>,
    /// normalized group DN -> member DNs as stored
    groups: BTreeMap<String, Vec<String>>,
    /// operation name -> how many of the next calls fail
    failures: BTreeMap<&'static str, usize>,
    log: Vec<String>,
}

#[derive(Clone)]
struct FakeDir {
    base: String,
    flavor: &'static DirectoryFlavor,
    /// The server's schema has the lock attribute (OpenLDAP: ppolicy).
    lock_schema: bool,
    state: Arc<Mutex<DirState>>,
}

impl FakeDir {
    fn new(kind: DirectoryKind) -> Self {
        Self {
            base: "DC=example,DC=com".into(),
            flavor: DirectoryFlavor::of(kind),
            lock_schema: true,
            state: Arc::new(Mutex::new(DirState::default())),
        }
    }

    /// A directory under another base DN.
    fn with_base(mut self, base: &str) -> Self {
        self.base = base.into();
        self
    }

    /// An OpenLDAP without the ppolicy overlay.
    fn without_lock_schema(mut self) -> Self {
        self.lock_schema = false;
        self
    }

    fn fail_next(&self, op: &'static str, times: usize) {
        self.state.lock().unwrap().failures.insert(op, times);
    }

    fn check(&self, op: &'static str, subject: &str) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.log.push(format!("{op} {subject}"));
        if let Some(n) = st.failures.get_mut(op) {
            if *n > 0 {
                *n -= 1;
                return Err(ChalkError::AdSync(format!("{op}: injected failure")));
            }
        }
        Ok(())
    }

    /// Replace attribute values as an LDAP modify does (no values: remove),
    /// then read the lock the way the server does.
    fn apply(&self, entry: &mut Entry, mods: Attrs) {
        for (attr, values) in mods {
            if values.is_empty() {
                entry.attrs.remove(&attr);
            } else {
                entry.attrs.insert(attr, values);
            }
        }
        entry.enabled = !self.flavor.is_locked(self.lock_value(entry));
    }

    fn lock_value<'e>(&self, entry: &'e Entry) -> Option<&'e str> {
        entry
            .attrs
            .get(self.flavor.lock.attr)
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    /// An account Chalk did not create.
    fn seed(&self, dn: &str, login: &str) {
        let mut entry = Entry {
            dn: dn.into(),
            login: login.into(),
            enabled: true,
            password: Vec::new(),
            attrs: BTreeMap::new(),
        };
        self.apply(&mut entry, self.flavor.unlock_mods());
        self.state
            .lock()
            .unwrap()
            .entries
            .insert(normalize_dn(dn), entry);
    }

    fn seed_group(&self, dn: &str, members: &[&str]) {
        self.state.lock().unwrap().groups.insert(
            normalize_dn(dn),
            members.iter().map(|m| m.to_string()).collect(),
        );
    }

    fn entry(&self, dn: &str) -> Option<Entry> {
        self.state
            .lock()
            .unwrap()
            .entries
            .get(&normalize_dn(dn))
            .cloned()
    }

    fn entry_by_login(&self, login: &str) -> Option<Entry> {
        self.state
            .lock()
            .unwrap()
            .entries
            .values()
            .find(|e| e.login == login)
            .cloned()
    }

    /// Whether `password` signs in to the account at `dn`: it exists, is not
    /// locked, and the stored password attribute verifies.
    fn signs_in(&self, dn: &str, password: &str) -> bool {
        let Some(entry) = self.entry(dn) else {
            return false;
        };
        let matches = match self.flavor.password {
            PasswordEncoding::UnicodePwd => entry.password == encode_unicode_pwd(password),
            PasswordEncoding::Ssha => {
                ssha_matches(&String::from_utf8_lossy(&entry.password), password)
            }
        };
        entry.enabled && matches
    }

    fn group_exists_now(&self, dn: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .groups
            .contains_key(&normalize_dn(dn))
    }

    fn members(&self, group_dn: &str) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .groups
            .get(&normalize_dn(group_dn))
            .cloned()
            .unwrap_or_default()
    }

    fn log(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }

    fn missing(dn: &str) -> ChalkError {
        ChalkError::AdSync(format!("noSuchObject: {dn}"))
    }

    fn lock_change(&self, op: &'static str, dn: &str, mods: Attrs) -> Result<()> {
        let shown: Vec<String> = mods
            .iter()
            .map(|(a, v)| format!("{a}={}", v.join("|")))
            .collect();
        self.check(op, &format!("{dn} {}", shown.join(" ")))?;
        if !self.lock_schema {
            return Err(ChalkError::AdSync(format!(
                "undefinedAttributeType: {}",
                self.flavor.lock.attr
            )));
        }
        let mut st = self.state.lock().unwrap();
        let entry = st
            .entries
            .get_mut(&normalize_dn(dn))
            .ok_or_else(|| Self::missing(dn))?;
        self.apply(entry, mods);
        Ok(())
    }
}

#[async_trait]
impl Directory for FakeDir {
    fn base_dn(&self) -> &str {
        &self.base
    }

    fn flavor(&self) -> &'static DirectoryFlavor {
        self.flavor
    }

    /// What the LDAP client reads (the schema's attribute types, the root
    /// DSE's controls, the lockout policies), judged by the flavour's own
    /// check. AD reads nothing.
    async fn verify_schema(&self) -> Result<()> {
        if !self.flavor.verifies_lock_schema {
            return Ok(());
        }
        self.check("verify_schema", &self.base)?;
        let seen = if self.lock_schema {
            LockSupport {
                attribute_types: vec![format!("( 1.1 NAME '{}' )", self.flavor.lock.attr)],
                supported_controls: vec![PPOLICY_CONTROL_OID.to_string()],
                lockout_policies: 1,
            }
        } else {
            LockSupport::default()
        };
        match self.flavor.lock_schema_problem(&seen) {
            None => Ok(()),
            Some(problem) => Err(ChalkError::AdSync(problem)),
        }
    }

    async fn ensure_ou_exists(&self, ou_dn: &str) -> Result<()> {
        self.check("ensure_ou", ou_dn)?;
        let mut st = self.state.lock().unwrap();
        for dn in crate::ou::ou_chain(ou_dn, &self.base) {
            st.ous.insert(normalize_dn(&dn));
        }
        Ok(())
    }

    /// AD refuses a login held anywhere itself; on OpenLDAP the client
    /// searches for it first. Either way a held login is NameTaken.
    async fn create_user(&self, user: &AdUserAttrs, password: &str) -> Result<CreateOutcome> {
        self.check("create", &user.dn)?;
        let mut st = self.state.lock().unwrap();
        let login_taken = st
            .entries
            .values()
            .any(|e| e.login.eq_ignore_ascii_case(&user.sam_account_name));
        if login_taken || st.entries.contains_key(&normalize_dn(&user.dn)) {
            return Ok(CreateOutcome::NameTaken);
        }
        let mut entry = Entry {
            dn: user.dn.clone(),
            login: user.sam_account_name.clone(),
            enabled: false,
            password: Vec::new(),
            attrs: BTreeMap::new(),
        };
        let mut added: Attrs = Vec::new();
        for (name, values) in self
            .flavor
            .user_add_attributes(user, password, &password_salt())
        {
            if name == self.flavor.password_attr {
                entry.password = values.into_iter().next().unwrap_or_default();
            } else {
                let text = values
                    .into_iter()
                    .map(|v| String::from_utf8(v).expect("text attribute"))
                    .collect();
                added.push((name.to_string(), text));
            }
        }
        self.apply(&mut entry, added);
        st.entries.insert(normalize_dn(&user.dn), entry);
        Ok(CreateOutcome::Created)
    }

    async fn modify_user(&self, dn: &str, mods: Attrs) -> Result<()> {
        let names: Vec<&str> = mods.iter().map(|(a, _)| a.as_str()).collect();
        self.check("modify", &format!("{dn} {}", names.join(",")))?;
        let mut st = self.state.lock().unwrap();
        let entry = st
            .entries
            .get_mut(&normalize_dn(dn))
            .ok_or_else(|| Self::missing(dn))?;
        self.apply(entry, mods);
        Ok(())
    }

    /// The flavour's own unlock replace, as the LDAP client sends it.
    async fn enable_user(&self, dn: &str) -> Result<()> {
        self.lock_change("enable", dn, self.flavor.unlock_mods())
    }

    /// The flavour's own lock replace, as the LDAP client sends it.
    async fn disable_user(&self, dn: &str) -> Result<()> {
        self.lock_change("disable", dn, self.flavor.lock_mods())
    }

    async fn move_user(&self, dn: &str, new_parent_dn: &str) -> Result<()> {
        self.check("move", dn)?;
        let mut st = self.state.lock().unwrap();
        let mut entry = st
            .entries
            .remove(&normalize_dn(dn))
            .ok_or_else(|| Self::missing(dn))?;
        let new_dn = reparent(dn, new_parent_dn);
        if dn_eq(&new_dn, dn) || st.entries.contains_key(&normalize_dn(&new_dn)) {
            st.entries.insert(normalize_dn(dn), entry);
            return Err(ChalkError::AdSync(format!("entryAlreadyExists: {new_dn}")));
        }
        // Membership follows the move: AD's linked attribute, OpenLDAP's
        // refint overlay.
        for members in st.groups.values_mut() {
            for m in members.iter_mut() {
                if dn_eq(m, dn) {
                    *m = new_dn.clone();
                }
            }
        }
        entry.dn = new_dn.clone();
        st.entries.insert(normalize_dn(&new_dn), entry);
        Ok(())
    }

    async fn delete_user(&self, dn: &str) -> Result<()> {
        self.check("delete", dn)?;
        let needs_member = self.flavor.group_requires_member();
        let mut st = self.state.lock().unwrap();
        st.entries
            .remove(&normalize_dn(dn))
            .ok_or_else(|| Self::missing(dn))?;
        for members in st.groups.values_mut() {
            let before = members.len();
            members.retain(|m| !dn_eq(m, dn));
            if needs_member && before > 0 && members.is_empty() {
                members.push(REFINT_NOTHING.to_string());
            }
        }
        Ok(())
    }

    async fn group_exists(&self, dn: &str) -> Result<bool> {
        self.check("group_exists", dn)?;
        Ok(self.group_exists_now(dn))
    }

    async fn create_group(&self, dn: &str, _name: &str, first_member: Option<&str>) -> Result<()> {
        let shown = first_member.map_or(String::new(), |m| format!(" member={m}"));
        self.check("create_group", &format!("{dn}{shown}"))?;
        if self.flavor.group_requires_member() && first_member.is_none() {
            return Err(ChalkError::AdSync(
                "objectClassViolation: object class 'groupOfNames' requires attribute 'member'"
                    .into(),
            ));
        }
        self.state.lock().unwrap().groups.insert(
            normalize_dn(dn),
            first_member.into_iter().map(str::to_string).collect(),
        );
        Ok(())
    }

    async fn add_user_to_group(&self, group_dn: &str, user_dn: &str) -> Result<()> {
        self.check("add_member", user_dn)?;
        let mut st = self.state.lock().unwrap();
        if !st.entries.contains_key(&normalize_dn(user_dn)) {
            return Err(Self::missing(user_dn));
        }
        let members = st
            .groups
            .get_mut(&normalize_dn(group_dn))
            .ok_or_else(|| Self::missing(group_dn))?;
        if members.iter().any(|m| dn_eq(m, user_dn)) {
            return Err(ChalkError::AdSync("attributeOrValueExists".into()));
        }
        members.push(user_dn.to_string());
        Ok(())
    }

    async fn remove_user_from_group(&self, group_dn: &str, user_dn: &str) -> Result<()> {
        self.check("remove_member", user_dn)?;
        let needs_member = self.flavor.group_requires_member();
        let mut st = self.state.lock().unwrap();
        let members = st
            .groups
            .get_mut(&normalize_dn(group_dn))
            .ok_or_else(|| Self::missing(group_dn))?;
        let kept: Vec<String> = members
            .iter()
            .filter(|m| !dn_eq(m, user_dn))
            .cloned()
            .collect();
        if kept.len() == members.len() {
            return Err(ChalkError::AdSync("noSuchAttribute".into()));
        }
        if needs_member && kept.is_empty() {
            return Err(ChalkError::AdSync(
                "objectClassViolation: object class 'groupOfNames' requires attribute 'member'"
                    .into(),
            ));
        }
        *members = kept;
        Ok(())
    }

    async fn list_group_members(&self, group_dn: &str) -> Result<Vec<String>> {
        self.check("list_members", group_dn)?;
        Ok(self.members(group_dn))
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const STUDENT_OU: &str = "OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com";
const GRADE10_OU: &str = "OU=10,OU=Lincoln HS,OU=Students,DC=example,DC=com";
const RETIRED_OU: &str = "OU=Retired,DC=example,DC=com";
const GROUPS_OU: &str = "OU=Groups,DC=example,DC=com";
const STUDENTS_GROUP: &str = "CN=Students,OU=Groups,DC=example,DC=com";
const TEACHERS_GROUP: &str = "CN=Teachers,OU=Groups,DC=example,DC=com";
const STAFF_GROUP: &str = "CN=Staff,OU=Groups,DC=example,DC=com";

/// Run each named `async fn(DirectoryKind)` as a test once per directory.
macro_rules! for_both_directories {
    ($($name:ident),* $(,)?) => {
        mod active_directory {
            $(
                #[tokio::test]
                async fn $name() {
                    super::$name(super::ActiveDirectory).await
                }
            )*
        }
        mod openldap {
            $(
                #[tokio::test]
                async fn $name() {
                    super::$name(super::OpenLdap).await
                }
            )*
        }
    };
}

for_both_directories!(
    a_first_sync_creates_the_account_and_records_it,
    move_to_ou_disables_the_moved_account_and_records_where_it_is,
    an_interrupted_departure_resumes_at_the_moved_dn,
    a_user_back_before_the_retry_is_moved_home,
    a_returning_user_is_re_enabled,
    a_user_returning_from_the_retired_ou_is_moved_back_and_enabled,
    delete_forgets_the_account_and_a_return_recreates_it,
    a_changed_user_is_modified_and_moved_and_a_removed_email_is_cleared,
    a_name_with_a_comma_moves_intact,
    the_school_placeholder_is_the_school_name,
    two_students_with_one_name_both_get_accounts,
    a_name_held_by_an_unmanaged_account_is_skipped,
    a_user_gives_up_after_max_create_attempts,
    the_birth_year_comes_from_demographics,
    an_unknown_password_placeholder_fails_the_run_before_any_change,
    groups_keep_unmanaged_members_and_take_new_accounts_at_once,
    a_departed_account_leaves_the_group_and_a_moved_one_stays,
    a_second_sync_is_refused_while_one_is_running,
    a_stale_running_row_is_abandoned_and_the_sync_proceeds,
    a_dry_run_counts_and_touches_nothing,
);

async fn repo() -> Arc<SqliteRepository> {
    let repo = match DatabasePool::new_sqlite_memory().await.unwrap() {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
    };
    // The school the fixtures' users belong to: {school} is its name.
    repo.upsert_org(&school("org-lincoln", "Lincoln HS"))
        .await
        .unwrap();
    repo
}

fn school(id: &str, name: &str) -> Org {
    Org {
        sourced_id: id.into(),
        status: Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        name: name.into(),
        org_type: OrgType::School,
        identifier: None,
        parent: None,
        children: vec![],
    }
}

fn student(id: &str, given: &str, family: &str) -> User {
    User {
        sourced_id: id.into(),
        status: Status::Active,
        date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        metadata: None,
        username: format!("{given}.{family}").to_lowercase(),
        user_ids: vec![],
        enabled_user: true,
        given_name: given.into(),
        family_name: family.into(),
        middle_name: None,
        role: RoleType::Student,
        identifier: None,
        email: Some(format!("{id}@example.com")),
        sms: None,
        phone: None,
        agents: vec![],
        orgs: vec!["org-lincoln".into()],
        grades: vec!["09".into()],
    }
}

fn teacher(id: &str, given: &str, family: &str) -> User {
    User {
        role: RoleType::Teacher,
        grades: vec![],
        ..student(id, given, family)
    }
}

/// The config for `kind`. Active Directory leaves `directory` unset, as
/// every config written before it existed does.
fn config(kind: DirectoryKind) -> AdSyncConfig {
    AdSyncConfig {
        enabled: true,
        sync_schedule: "0 3 * * *".into(),
        connection: AdConnectionConfig {
            base_dn: "DC=example,DC=com".into(),
            ..Default::default()
        },
        ou_mapping: Some(AdOuMappingConfig {
            students: "/Students/{school}/{grade}".into(),
            teachers: "/Teachers/{school}".into(),
            staff: "/Staff/{school}".into(),
        }),
        groups: None,
        passwords: None,
        options: AdSyncOptions {
            manage_ous: true,
            ..AdSyncOptions::default()
        },
        directory: (kind != DirectoryKind::default()).then_some(kind),
    }
}

/// The DN `kind` gives an account: `CN=<display>` or `uid=<login>`.
fn dn_for(kind: DirectoryKind, login: &str, display: &str, ou: &str) -> String {
    DirectoryFlavor::of(kind).user_dn(login, display, ou)
}

fn engine(
    repo: &Arc<SqliteRepository>,
    dir: &FakeDir,
    config: AdSyncConfig,
) -> AdSyncEngine<SqliteRepository, FakeDir> {
    AdSyncEngine::new(repo.clone(), dir.clone(), config)
}

async fn state(repo: &Arc<SqliteRepository>, id: &str) -> Option<AdSyncUserState> {
    repo.get_ad_sync_state(id).await.unwrap()
}

/// Provision `user` with a first (real) run and return their state.
async fn provisioned(
    repo: &Arc<SqliteRepository>,
    dir: &FakeDir,
    config: &AdSyncConfig,
    user: &User,
) -> AdSyncUserState {
    repo.upsert_user(user).await.unwrap();
    let summary = engine(repo, dir, config.clone())
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    state(repo, &user.sourced_id).await.expect("provisioned")
}

async fn depart(repo: &Arc<SqliteRepository>, user: &User) {
    let mut gone = user.clone();
    gone.status = Status::ToBeDeleted;
    repo.upsert_user(&gone).await.unwrap();
}

async fn run(repo: &Arc<SqliteRepository>, dir: &FakeDir, config: &AdSyncConfig) -> SyncSummary {
    engine(repo, dir, config.clone())
        .run_sync(false, false)
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------
// Conformance
// ---------------------------------------------------------------------------

/// The plans, their outcomes and the deprovision actions agree with
/// AdAccountLifecycle; the create retry bound with AdUsernameAllocation.
#[test]
fn conforms_to_tla_ad_account_lifecycle() {
    use chalk_formal::Value;
    let spec = chalk_formal::Spec::load("AdAccountLifecycle");
    spec.assert_strings("Steps", Step::ALL.map(|s| s.as_str()));
    spec.assert_strings(
        "DeprovisionActions",
        DeprovisionAction::ALL.map(|a| a.as_str()),
    );
    spec.assert_mapping(
        "Plans",
        Situation::ALL,
        |s| s.as_str(),
        |s| {
            Value::Tuple(
                s.plan()
                    .iter()
                    .map(|step| Value::from(step.as_str()))
                    .collect(),
            )
        },
    );
    spec.assert_mapping(
        "PlanOutcome",
        Situation::ALL,
        |s| s.as_str(),
        |s| s.outcome().as_str(),
    );
    for action in DeprovisionAction::ALL {
        assert_eq!(DeprovisionAction::parse(action.as_str()), Some(action));
    }
    assert_eq!(DeprovisionAction::parse("archive"), None);

    let names = chalk_formal::Spec::load("AdUsernameAllocation");
    names.assert_int("MaxCreateAttempts", MAX_CREATE_ATTEMPTS);
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

fn sample_state(status: AdSyncStatus, ou: &str, hash: &str) -> AdSyncUserState {
    AdSyncUserState {
        user_sourced_id: "u1".into(),
        ad_dn: format!("CN=Ann Lee,{ou}"),
        ad_sam_account_name: "alee".into(),
        ad_upn: Some("alee@example.com".into()),
        ad_ou: ou.into(),
        field_hash: hash.into(),
        sync_status: status,
        initial_password: None,
        last_synced_at: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

#[test]
fn classification_matches_the_model() {
    let synced = sample_state(AdSyncStatus::Synced, STUDENT_OU, "h");
    let disabled = sample_state(AdSyncStatus::Disabled, STUDENT_OU, "h");
    let retired = sample_state(AdSyncStatus::Disabled, RETIRED_OU, "h");
    let c = |s: Option<&AdSyncUserState>, h: &str, full: bool| {
        classify_active(s, h, STUDENT_OU, full, true)
    };
    assert_eq!(c(None, "h", false), Situation::New);
    assert_eq!(
        classify_active(None, "h", STUDENT_OU, false, false),
        Situation::NotProvisioned
    );
    assert_eq!(c(Some(&synced), "h", false), Situation::Unchanged);
    assert_eq!(c(Some(&synced), "h", true), Situation::Changed);
    assert_eq!(c(Some(&synced), "other", false), Situation::Changed);
    assert_eq!(c(Some(&disabled), "h", false), Situation::Returning);
    assert_eq!(c(Some(&retired), "h", false), Situation::ReturningMoved);
    let elsewhere = sample_state(AdSyncStatus::Synced, RETIRED_OU, "h");
    assert_eq!(
        c(Some(&elsewhere), "h", false),
        Situation::ChangedMoved,
        "an account in the wrong OU moves even when the hash is unchanged"
    );
    // The OU comparison ignores case, as the directory does.
    let shouty = sample_state(AdSyncStatus::Synced, &STUDENT_OU.to_uppercase(), "h");
    assert_eq!(c(Some(&shouty), "h", false), Situation::Unchanged);

    use DeprovisionAction::*;
    assert_eq!(
        classify_departed(&synced, Disable, None),
        Situation::DepartedDisable
    );
    assert_eq!(
        classify_departed(&synced, MoveToOu, Some(RETIRED_OU)),
        Situation::DepartedMove
    );
    assert_eq!(
        classify_departed(&synced, MoveToOu, None),
        Situation::DepartedDisable,
        "move_to_ou without a deprovision_ou disables in place"
    );
    let moved = sample_state(AdSyncStatus::Synced, RETIRED_OU, "h");
    assert_eq!(
        classify_departed(&moved, MoveToOu, Some(RETIRED_OU)),
        Situation::DepartedDisable,
        "already moved (a retry): just disable"
    );
    assert_eq!(
        classify_departed(&synced, Delete, None),
        Situation::DepartedDelete
    );
    assert_eq!(
        classify_departed(&disabled, Delete, None),
        Situation::Retired
    );
}

#[test]
fn group_changes_never_touch_unmanaged_members() {
    let desired = vec!["CN=A,OU=S,DC=x".to_string(), "CN=B,OU=S,DC=x".to_string()];
    let current = vec![
        "cn=a,ou=s,dc=x".to_string(),         // already in, different case
        "CN=Old,OU=S,DC=x".to_string(),       // managed, departed
        "CN=Helpdesk,OU=IT,DC=x".to_string(), // added by hand
    ];
    let managed = vec![
        "CN=A,OU=S,DC=x".to_string(),
        "CN=B,OU=S,DC=x".to_string(),
        "CN=Old,OU=S,DC=x".to_string(),
    ];
    let (adds, removes) = membership_changes(&desired, &current, &managed);
    assert_eq!(adds, vec!["CN=B,OU=S,DC=x".to_string()]);
    assert_eq!(removes, vec!["CN=Old,OU=S,DC=x".to_string()]);
}

// ---------------------------------------------------------------------------
// Lifecycle, end to end (each runs once per directory)
// ---------------------------------------------------------------------------

async fn a_first_sync_creates_the_account_and_records_it(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let st = provisioned(&repo, &dir, &config(kind), &student("u1", "Ann", "Lee")).await;
    assert_eq!(st.ad_dn, dn_for(kind, "alee", "Ann Lee", STUDENT_OU));
    assert_eq!(st.ad_ou, STUDENT_OU);
    assert_eq!(st.ad_sam_account_name, "alee");
    assert_eq!(st.sync_status, AdSyncStatus::Synced);
    assert!(dir.entry(&st.ad_dn).unwrap().enabled);
    assert!(dir.signs_in(&st.ad_dn, st.initial_password.as_deref().unwrap()));
    let run = repo.get_latest_ad_sync_run().await.unwrap().unwrap();
    assert_eq!(run.status, AdSyncRunStatus::Completed);
    assert_eq!(run.users_created, 1);
}

/// Regression: move_to_ou disabled the PRE-move DN, so the disable failed
/// every run and the state kept pointing at a DN that no longer existed.
async fn move_to_ou_disables_the_moved_account_and_records_where_it_is(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let mut cfg = config(kind);
    cfg.options.deprovision_action = "move_to_ou".into();
    cfg.options.deprovision_ou = Some("/Retired".into());
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;

    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_disabled, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.sync_status, AdSyncStatus::Disabled);
    assert_eq!(st.ad_ou, RETIRED_OU);
    assert_eq!(st.ad_dn, dn_for(kind, "alee", "Ann Lee", RETIRED_OU));
    let entry = dir
        .entry(&st.ad_dn)
        .expect("the account is in the retired OU");
    assert!(!entry.enabled);
}

/// A departure interrupted after its move records the new DN at once, so the
/// retry disables the account where it now is.
async fn an_interrupted_departure_resumes_at_the_moved_dn(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let mut cfg = config(kind);
    cfg.options.deprovision_action = "move_to_ou".into();
    cfg.options.deprovision_ou = Some("/Retired".into());
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;

    dir.fail_next("disable", 1);
    let first = run(&repo, &dir, &cfg).await;
    assert_eq!(first.errors, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.ad_ou, RETIRED_OU, "the move is recorded");
    assert_eq!(st.sync_status, AdSyncStatus::Synced, "the disable is not");

    let second = run(&repo, &dir, &cfg).await;
    assert_eq!(second.errors, 0, "{:?}", second.error_details);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.sync_status, AdSyncStatus::Disabled);
    assert!(!dir.entry(&st.ad_dn).unwrap().enabled);
    assert!(
        !dir.log()
            .iter()
            .filter(|l| l.starts_with("move"))
            .nth(1)
            .is_some(),
        "moved once, not again"
    );
}

/// TLC's counterexample in AdAccountLifecycle: the departure's move lands,
/// its disable fails, and the user comes back before the next run. The
/// account is in the retired OU with an unchanged field hash; the OU check
/// brings it home.
async fn a_user_back_before_the_retry_is_moved_home(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let mut cfg = config(kind);
    cfg.options.deprovision_action = "move_to_ou".into();
    cfg.options.deprovision_ou = Some("/Retired".into());
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;
    dir.fail_next("disable", 1);
    run(&repo, &dir, &cfg).await;

    repo.upsert_user(&ann).await.unwrap(); // back, unchanged
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_updated, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.ad_ou, STUDENT_OU);
    assert!(
        dir.entry(&dn_for(kind, "alee", "Ann Lee", STUDENT_OU))
            .unwrap()
            .enabled
    );
}

/// Regression: a user who came back after being disabled was marked synced
/// (or left alone) with the account still disabled.
async fn a_returning_user_is_re_enabled(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let cfg = config(kind);
    let ann = student("u1", "Ann", "Lee");
    let first = provisioned(&repo, &dir, &cfg, &ann).await;
    let password = first.initial_password.clone().unwrap();
    depart(&repo, &ann).await;
    run(&repo, &dir, &cfg).await;
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.sync_status, AdSyncStatus::Disabled);
    assert!(!dir.entry(&st.ad_dn).unwrap().enabled);
    assert!(!dir.signs_in(&st.ad_dn, &password), "locked out");

    repo.upsert_user(&ann).await.unwrap();
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_updated, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.sync_status, AdSyncStatus::Synced);
    assert!(dir.signs_in(&st.ad_dn, &password), "sign-in is back on");
}

async fn a_user_returning_from_the_retired_ou_is_moved_back_and_enabled(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let mut cfg = config(kind);
    cfg.options.deprovision_action = "move_to_ou".into();
    cfg.options.deprovision_ou = Some("/Retired".into());
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;
    run(&repo, &dir, &cfg).await;

    repo.upsert_user(&ann).await.unwrap();
    run(&repo, &dir, &cfg).await;
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.ad_ou, STUDENT_OU);
    assert_eq!(st.sync_status, AdSyncStatus::Synced);
    assert!(dir.entry(&st.ad_dn).unwrap().enabled);
}

/// With the delete action the state goes with the account, so a returning
/// user is provisioned afresh instead of being "re-enabled" at a DN that no
/// longer exists.
async fn delete_forgets_the_account_and_a_return_recreates_it(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let mut cfg = config(kind);
    cfg.options.deprovision_action = "delete".into();
    let ann = student("u1", "Ann", "Lee");
    let first = provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.users_disabled, 1);
    assert!(dir.entry(&first.ad_dn).is_none());
    assert!(state(&repo, "u1").await.is_none());

    repo.upsert_user(&ann).await.unwrap();
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.users_created, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert!(dir.entry(&st.ad_dn).unwrap().enabled);
}

async fn a_changed_user_is_modified_and_moved_and_a_removed_email_is_cleared(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let cfg = config(kind);
    let mut ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    ann.grades = vec!["10".into()];
    ann.email = None;
    repo.upsert_user(&ann).await.unwrap();

    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_updated, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.ad_ou, GRADE10_OU);
    assert_eq!(st.ad_dn, dn_for(kind, "alee", "Ann Lee", GRADE10_OU));
    let entry = dir.entry(&st.ad_dn).unwrap();
    assert!(
        !entry.attrs.contains_key("mail"),
        "the stale address is gone"
    );
    assert_eq!(st.field_hash, compute_field_hash(&ann));
}

/// A comma in a name used to break both the move (the RDN was cut at the
/// escaped comma) and the recorded DN. On OpenLDAP the RDN is the uid, and
/// the name with its comma is in `cn`.
async fn a_name_with_a_comma_moves_intact(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let cfg = config(kind);
    let mut jr = student("u1", "Sam", "Hill, Jr.");
    let st = provisioned(&repo, &dir, &cfg, &jr).await;
    let expected_rdn = match kind {
        ActiveDirectory => "CN=Sam Hill\\, Jr.",
        OpenLdap => "uid=shilljr",
    };
    assert_eq!(split_rdn(&st.ad_dn).0, expected_rdn);
    jr.grades = vec!["10".into()];
    repo.upsert_user(&jr).await.unwrap();
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.ad_dn, format!("{expected_rdn},{GRADE10_OU}"));
    let entry = dir.entry(&st.ad_dn).unwrap();
    assert_eq!(
        entry.attrs["displayName"],
        vec!["Sam Hill, Jr.".to_string()]
    );
}

/// Regression: `{school}` was filled with the org's sourcedId, so OUs were
/// named after opaque ids. It is the school's name now; an org with no name
/// falls back to its id, and a `/` in a name cannot add an OU level.
async fn the_school_placeholder_is_the_school_name(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    repo.upsert_org(&school("org-k8", "K-8/Middle"))
        .await
        .unwrap();
    repo.upsert_org(&school("org-blank", "  ")).await.unwrap();
    let ann = student("u1", "Ann", "Lee");
    let mut ben = student("u2", "Ben", "Ode");
    ben.orgs = vec!["org-k8".into()];
    let mut cy = student("u3", "Cy", "Ray");
    cy.orgs = vec!["org-blank".into()];
    cy.grades = vec![];
    for u in [&ann, &ben, &cy] {
        repo.upsert_user(u).await.unwrap();
    }
    let summary = run(&repo, &dir, &config(kind)).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(state(&repo, "u1").await.unwrap().ad_ou, STUDENT_OU);
    assert_eq!(
        state(&repo, "u2").await.unwrap().ad_ou,
        "OU=09,OU=K-8-Middle,OU=Students,DC=example,DC=com"
    );
    assert_eq!(
        state(&repo, "u3").await.unwrap().ad_ou,
        "OU=org-blank,OU=Students,DC=example,DC=com",
        "no name: the id; no grade: no empty level"
    );
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// Regression: two students with one name in one grade got the same DN, and
/// the second create failed on every run, forever. On OpenLDAP the uid RDN
/// is unique with the login.
async fn two_students_with_one_name_both_get_accounts(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    repo.upsert_user(&student("u1", "Maria", "Garcia"))
        .await
        .unwrap();
    repo.upsert_user(&student("u2", "Maria", "Garcia"))
        .await
        .unwrap();
    let summary = run(&repo, &dir, &config(kind)).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_created, 2);
    let a = state(&repo, "u1").await.unwrap();
    let b = state(&repo, "u2").await.unwrap();
    assert_ne!(a.ad_sam_account_name, b.ad_sam_account_name);
    let dns: BTreeSet<String> = [a.ad_dn, b.ad_dn].into();
    let expected: BTreeSet<String> = match kind {
        ActiveDirectory => [
            format!("CN=Maria Garcia,{STUDENT_OU}"),
            format!("CN=Maria Garcia (mgarcia2),{STUDENT_OU}"),
        ]
        .into(),
        OpenLdap => [
            format!("uid=mgarcia,{STUDENT_OU}"),
            format!("uid=mgarcia2,{STUDENT_OU}"),
        ]
        .into(),
    };
    assert_eq!(dns, expected);
}

/// Regression: a login already held by an account Chalk does not manage
/// failed the create on every run; now the next name is tried. AD refuses
/// the duplicate itself; OpenLDAP would accept it in another OU, so the
/// client searches for the uid first.
async fn a_name_held_by_an_unmanaged_account_is_skipped(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let unmanaged = dn_for(kind, "alee", "Ann Lee", "OU=Staff,DC=example,DC=com");
    dir.seed(&unmanaged, "alee");
    let st = provisioned(&repo, &dir, &config(kind), &student("u1", "Ann", "Lee")).await;
    assert_eq!(st.ad_sam_account_name, "alee2");
    let expected = match kind {
        ActiveDirectory => format!("CN=Ann Lee (alee2),{STUDENT_OU}"),
        OpenLdap => format!("uid=alee2,{STUDENT_OU}"),
    };
    assert_eq!(st.ad_dn, expected);
    assert!(dir.entry(&unmanaged).unwrap().enabled, "untouched");
}

async fn a_user_gives_up_after_max_create_attempts(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    dir.seed("CN=x1,DC=example,DC=com", "alee");
    for n in 2..=MAX_CREATE_ATTEMPTS {
        dir.seed(&format!("CN=x{n},DC=example,DC=com"), &format!("alee{n}"));
    }
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let summary = run(&repo, &dir, &config(kind)).await;
    assert_eq!(summary.errors, 1);
    assert!(summary
        .error_details
        .unwrap()
        .contains("no free account name"));
    assert!(state(&repo, "u1").await.is_none());
    let creates = dir
        .log()
        .iter()
        .filter(|l| l.starts_with("create "))
        .count();
    assert_eq!(creates, MAX_CREATE_ATTEMPTS as usize);
}

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

/// Regression: `{birthYear}` (the documented example) always resolved to "".
async fn the_birth_year_comes_from_demographics(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let mut cfg = config(kind);
    cfg.passwords = Some(AdPasswordConfig {
        pattern: "{lastName}{birthYear}!".into(),
        min_length: 8,
    });
    let ann = student("u1", "Ann", "Lee");
    repo.upsert_user(&ann).await.unwrap();
    repo.upsert_demographics(&Demographics {
        sourced_id: "u1".into(),
        status: Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        birth_date: Some(NaiveDate::from_ymd_opt(2011, 4, 2).unwrap()),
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
    })
    .await
    .unwrap();
    run(&repo, &dir, &cfg).await;
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.initial_password.as_deref(), Some("Lee2011!"));
    assert!(dir.signs_in(&st.ad_dn, "Lee2011!"));
}

/// Regression: an unknown placeholder became part of every password.
async fn an_unknown_password_placeholder_fails_the_run_before_any_change(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let mut cfg = config(kind);
    cfg.passwords = Some(AdPasswordConfig {
        pattern: "{lastname}{random4}".into(),
        min_length: 12,
    });
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let err = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("{lastname}"), "{err}");
    assert!(dir.log().is_empty(), "the directory was not touched");
    let run = repo.get_latest_ad_sync_run().await.unwrap().unwrap();
    assert_eq!(run.status, AdSyncRunStatus::Failed);
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

fn with_groups(mut cfg: AdSyncConfig) -> AdSyncConfig {
    cfg.options.manage_groups = true;
    cfg.groups = Some(AdGroupConfig {
        enabled: true,
        base_ou: Some("OU=Groups".into()),
    });
    cfg
}

/// Regressions: the reconcile removed every member Chalk had not added (an
/// IT account put in the Students group by hand), and it ran against the
/// states from the start of the run, so accounts created in the run were
/// not added until the next one.
async fn groups_keep_unmanaged_members_and_take_new_accounts_at_once(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let helpdesk = dn_for(kind, "helpdesk", "Helpdesk", "OU=IT,DC=example,DC=com");
    dir.seed(&helpdesk, "helpdesk");
    dir.seed_group(STUDENTS_GROUP, &[&helpdesk]);
    let st = provisioned(
        &repo,
        &dir,
        &with_groups(config(kind)),
        &student("u1", "Ann", "Lee"),
    )
    .await;

    let members = dir.members(STUDENTS_GROUP);
    assert!(
        members.iter().any(|m| dn_eq(m, &helpdesk)),
        "kept: {members:?}"
    );
    assert!(
        members.iter().any(|m| dn_eq(m, &st.ad_dn)),
        "added in the same run: {members:?}"
    );
}

async fn a_departed_account_leaves_the_group_and_a_moved_one_stays(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    let cfg = with_groups(config(kind));
    let mut ann = student("u1", "Ann", "Lee");
    let ben = student("u2", "Ben", "Ode");
    repo.upsert_user(&ben).await.unwrap();
    provisioned(&repo, &dir, &cfg, &ann).await;
    assert_eq!(dir.members(STUDENTS_GROUP).len(), 2);

    // Ann changes grade (moves); Ben leaves.
    ann.grades = vec!["10".into()];
    repo.upsert_user(&ann).await.unwrap();
    depart(&repo, &ben).await;
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    let members = dir.members(STUDENTS_GROUP);
    let ann_dn = state(&repo, "u1").await.unwrap().ad_dn;
    assert_eq!(members.len(), 1, "{members:?}");
    assert!(dn_eq(&members[0], &ann_dn));
}

// ---------------------------------------------------------------------------
// The run claim
// ---------------------------------------------------------------------------

async fn a_second_sync_is_refused_while_one_is_running(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let held = repo
        .claim_ad_sync_run(false, Utc::now() - Duration::hours(1))
        .await
        .unwrap()
        .expect("first claim");
    let err = engine(&repo, &dir, config(kind))
        .run_sync(false, false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");
    assert!(dir.log().is_empty(), "the refused run touched nothing");
    let runs = repo.list_ad_sync_runs(10).await.unwrap();
    assert_eq!(runs.len(), 1, "no second row");
    assert_eq!(runs[0].id, held.id);
}

async fn a_stale_running_row_is_abandoned_and_the_sync_proceeds(kind: DirectoryKind) {
    let repo = repo().await;
    let dir = FakeDir::new(kind);
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let crashed = repo
        .claim_ad_sync_run(false, Utc::now())
        .await
        .unwrap()
        .unwrap();
    // A claim that considers everything started before "the future" stale.
    let next = repo
        .claim_ad_sync_run(false, Utc::now() + Duration::hours(1))
        .await
        .unwrap()
        .expect("the crashed row no longer blocks");
    let old = repo.get_ad_sync_run(&crashed.id).await.unwrap().unwrap();
    assert_eq!(old.status, AdSyncRunStatus::Failed);
    assert_eq!(old.error_details.as_deref(), Some(ABANDONED_RUN_DETAILS));
    repo.update_ad_sync_run(
        &next.id,
        AdSyncRunStatus::Completed,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        None,
    )
    .await
    .unwrap();
    let summary = run(&repo, &dir, &config(kind)).await;
    assert_eq!(summary.users_created, 1);
}

async fn a_dry_run_counts_and_touches_nothing(kind: DirectoryKind) {
    let repo = repo().await;
    // Not even the schema check: a dry run sends nothing at all.
    let dir = FakeDir::new(kind).without_lock_schema();
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let summary = engine(&repo, &dir, with_groups(config(kind)))
        .run_sync(true, false)
        .await
        .unwrap();
    assert_eq!(summary.users_created, 1);
    assert!(dir.log().is_empty());
    assert!(state(&repo, "u1").await.is_none());
    assert!(dir.entry_by_login("alee").is_none());
}

// ---------------------------------------------------------------------------
// Active Directory: the operations it always sent
// ---------------------------------------------------------------------------

/// A whole AD lifecycle (create, groups, disable, re-enable) sends exactly
/// the operations the engine sent before OpenLDAP existed: no schema read,
/// empty security groups created up front, userAccountControl 514 and 512.
/// The request contents are pinned in flavor.rs.
#[tokio::test]
async fn the_active_directory_operations_are_unchanged() {
    let repo = repo().await;
    let dir = FakeDir::new(ActiveDirectory);
    let cfg = with_groups(config(ActiveDirectory));
    let ann = student("u1", "Ann", "Lee");
    let ann_dn = format!("CN=Ann Lee,{STUDENT_OU}");
    // Every later run: the three groups exist; only Students changes.
    let groups = |students_change: String| -> Vec<String> {
        let mut ops = Vec::new();
        for group in [STUDENTS_GROUP, TEACHERS_GROUP, STAFF_GROUP] {
            ops.push(format!("ensure_ou {GROUPS_OU}"));
            ops.push(format!("group_exists {group}"));
            ops.push(format!("list_members {group}"));
            if group == STUDENTS_GROUP {
                ops.push(students_change.clone());
            }
        }
        ops
    };

    provisioned(&repo, &dir, &cfg, &ann).await;
    let mut expected = vec![
        format!("ensure_ou {STUDENT_OU}"),
        format!("create {ann_dn}"),
    ];
    // First run: all three groups are created, empty, then Ann is added.
    for (i, group) in [STUDENTS_GROUP, TEACHERS_GROUP, STAFF_GROUP]
        .into_iter()
        .enumerate()
    {
        expected.push(format!("ensure_ou {GROUPS_OU}"));
        expected.push(format!("group_exists {group}"));
        expected.push(format!("create_group {group}"));
        expected.push(format!("list_members {group}"));
        if i == 0 {
            expected.push(format!("add_member {ann_dn}"));
        }
    }
    assert_eq!(dir.log(), expected);

    depart(&repo, &ann).await;
    run(&repo, &dir, &cfg).await;
    let mut expected_2 = expected.clone();
    expected_2.push(format!("disable {ann_dn} userAccountControl=514"));
    expected_2.extend(groups(format!("remove_member {ann_dn}")));
    assert_eq!(dir.log(), expected_2);

    repo.upsert_user(&ann).await.unwrap();
    run(&repo, &dir, &cfg).await;
    let mut expected_3 = expected_2.clone();
    expected_3.push(format!("modify {ann_dn} displayName,givenName,sn,mail"));
    expected_3.push(format!("enable {ann_dn} userAccountControl=512"));
    expected_3.extend(groups(format!("add_member {ann_dn}")));
    assert_eq!(dir.log(), expected_3);
}

// ---------------------------------------------------------------------------
// OpenLDAP: ppolicy locks, groupOfNames, hashed passwords, the schema check
// ---------------------------------------------------------------------------

/// Disabling sets ppolicy's permanent lock; enabling removes it; sign-in
/// follows.
#[tokio::test]
async fn openldap_disables_with_the_ppolicy_lock_and_enables_by_removing_it() {
    let repo = repo().await;
    let dir = FakeDir::new(OpenLdap);
    let cfg = config(OpenLdap);
    let ann = student("u1", "Ann", "Lee");
    let st = provisioned(&repo, &dir, &cfg, &ann).await;
    let password = st.initial_password.clone().unwrap();
    let lock = |dn: &str| {
        dir.entry(dn)
            .unwrap()
            .attrs
            .get("pwdAccountLockedTime")
            .cloned()
    };
    assert_eq!(lock(&st.ad_dn), None, "created unlocked");
    assert!(dir.signs_in(&st.ad_dn, &password));

    depart(&repo, &ann).await;
    run(&repo, &dir, &cfg).await;
    assert_eq!(lock(&st.ad_dn), Some(vec!["000001010000Z".to_string()]));
    assert!(!dir.signs_in(&st.ad_dn, &password));
    assert_eq!(
        state(&repo, "u1").await.unwrap().sync_status,
        AdSyncStatus::Disabled
    );

    repo.upsert_user(&ann).await.unwrap();
    run(&repo, &dir, &cfg).await;
    assert_eq!(lock(&st.ad_dn), None, "the lock is removed, not blanked");
    assert!(dir.signs_in(&st.ad_dn, &password));
    assert!(dir
        .log()
        .contains(&format!("enable {} pwdAccountLockedTime=", st.ad_dn)));
}

/// Never plaintext in the directory: userPassword is `{SSHA}`, and the
/// initial password (what the export hands out) signs in.
#[tokio::test]
async fn openldap_passwords_are_stored_hashed() {
    let repo = repo().await;
    let dir = FakeDir::new(OpenLdap);
    let st = provisioned(&repo, &dir, &config(OpenLdap), &student("u1", "Ann", "Lee")).await;
    let initial = st.initial_password.clone().unwrap();
    let stored = String::from_utf8(dir.entry(&st.ad_dn).unwrap().password).unwrap();
    assert!(stored.starts_with("{SSHA}"), "{stored}");
    assert_ne!(stored, initial);
    assert!(dir.signs_in(&st.ad_dn, &initial));
    assert!(!dir.signs_in(&st.ad_dn, "wrong"));
    assert_eq!(st.ad_upn, None, "OpenLDAP has no principal name");
    let entry = dir.entry(&st.ad_dn).unwrap();
    assert_eq!(entry.attrs["uid"], vec!["alee".to_string()]);
    assert_eq!(entry.attrs["cn"], vec!["Ann Lee".to_string()]);
}

/// groupOfNames needs a member: a group is created with its first one, and
/// one with nobody to hold waits for its first (AD makes them all, empty).
#[tokio::test]
async fn openldap_groups_are_created_with_their_first_member() {
    let repo = repo().await;
    let dir = FakeDir::new(OpenLdap);
    let cfg = with_groups(config(OpenLdap));
    let st = provisioned(&repo, &dir, &cfg, &student("u1", "Ann", "Lee")).await;
    assert_eq!(dir.members(STUDENTS_GROUP), vec![st.ad_dn.clone()]);
    assert!(dir.log().contains(&format!(
        "create_group {STUDENTS_GROUP} member={}",
        st.ad_dn
    )));
    assert!(!dir.group_exists_now(TEACHERS_GROUP), "nobody to put in it");
    let first = repo.get_latest_ad_sync_run().await.unwrap().unwrap();
    assert_eq!(first.groups_created, 1);
    assert_eq!(first.groups_updated, 1);

    repo.upsert_user(&teacher("t1", "Tia", "Moss"))
        .await
        .unwrap();
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.groups_created, 1);
    let tia = state(&repo, "t1").await.unwrap();
    assert_eq!(dir.members(TEACHERS_GROUP), vec![tia.ad_dn]);
    assert!(!dir.group_exists_now(STAFF_GROUP));
}

/// The last member of a groupOfNames is never removed: it stays, the run
/// says so without counting an error, and it goes once someone joins.
#[tokio::test]
async fn openldap_keeps_a_groups_last_member_and_says_so() {
    let repo = repo().await;
    let dir = FakeDir::new(OpenLdap);
    let cfg = with_groups(config(OpenLdap));
    let ann = student("u1", "Ann", "Lee");
    let ann_dn = provisioned(&repo, &dir, &cfg, &ann).await.ad_dn;
    depart(&repo, &ann).await;

    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(dir.members(STUDENTS_GROUP), vec![ann_dn.clone()]);
    let details = summary.error_details.unwrap();
    assert!(
        details.contains("Students") && details.contains(&ann_dn) && details.contains("kept"),
        "{details}"
    );
    assert!(!dir.log().iter().any(|l| l.starts_with("remove_member")));

    repo.upsert_user(&student("u2", "Ben", "Ode"))
        .await
        .unwrap();
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.error_details, None);
    let ben_dn = state(&repo, "u2").await.unwrap().ad_dn;
    assert_eq!(dir.members(STUDENTS_GROUP), vec![ben_dn]);
}

/// A deleted last member leaves refint's placeholder, which is not Chalk's
/// to remove; the next member joins beside it.
#[tokio::test]
async fn openldap_a_refint_placeholder_member_is_left_alone() {
    let repo = repo().await;
    let dir = FakeDir::new(OpenLdap);
    let mut cfg = with_groups(config(OpenLdap));
    cfg.options.deprovision_action = "delete".into();
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;
    run(&repo, &dir, &cfg).await;
    assert_eq!(
        dir.members(STUDENTS_GROUP),
        vec![REFINT_NOTHING.to_string()]
    );

    repo.upsert_user(&student("u2", "Ben", "Ode"))
        .await
        .unwrap();
    let summary = run(&repo, &dir, &cfg).await;
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    let ben_dn = state(&repo, "u2").await.unwrap().ad_dn;
    assert_eq!(
        dir.members(STUDENTS_GROUP),
        vec![REFINT_NOTHING.to_string(), ben_dn]
    );
}

/// An OpenLDAP without ppolicy would refuse every disable. The run fails up
/// front, says what to load, and changes nothing: it used to provision
/// accounts and then fail each departure, leaving leavers able to sign in.
#[tokio::test]
async fn openldap_without_ppolicy_fails_the_run_before_any_change() {
    let repo = repo().await;
    let dir = FakeDir::new(OpenLdap).without_lock_schema();
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let err = engine(&repo, &dir, with_groups(config(OpenLdap)))
        .run_sync(false, false)
        .await
        .unwrap_err();
    let message = err.to_string();
    assert!(
        message.contains("pwdAccountLockedTime") && message.contains("ppolicy"),
        "{message}"
    );
    assert_eq!(dir.log(), vec![format!("verify_schema {}", dir.base)]);
    assert!(state(&repo, "u1").await.is_none());
    let run = repo.get_latest_ad_sync_run().await.unwrap().unwrap();
    assert_eq!(run.status, AdSyncRunStatus::Failed);
    assert!(run.error_details.unwrap().contains("ppolicy"));
}

/// A client built for one server and a config naming the other is refused
/// before anything is sent.
#[tokio::test]
async fn a_client_for_the_wrong_directory_is_refused() {
    let repo = repo().await;
    let dir = FakeDir::new(ActiveDirectory);
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let err = engine(&repo, &dir, config(OpenLdap))
        .run_sync(false, false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("for_sync"), "{err}");
    assert!(dir.log().is_empty());
}

/// The UPN suffix is the base DN's domain: `alee@example.com` for the
/// uppercase base DN every pinned AD test uses, and the same (with the
/// labels' own case) for a lowercase, spaced or OU-prefixed one, which used
/// to give `alee@`.
#[tokio::test]
async fn the_upn_suffix_is_the_base_dns_domain_however_it_is_written() {
    for (base, domain) in [
        ("DC=example,DC=com", "example.com"),
        ("dc=example,dc=com", "example.com"),
        ("DC=Example, dc=COM", "Example.COM"),
        ("ou=People, dc=example , dc=com", "example.com"),
    ] {
        let repo = repo().await;
        let dir = FakeDir::new(ActiveDirectory).with_base(base);
        let st = provisioned(
            &repo,
            &dir,
            &config(ActiveDirectory),
            &student("u1", "Ann", "Lee"),
        )
        .await;
        let upn = format!("alee@{domain}");
        assert_eq!(st.ad_upn.as_deref(), Some(upn.as_str()), "{base}");
        let entry = dir.entry(&st.ad_dn).unwrap();
        assert_eq!(entry.attrs["userPrincipalName"], vec![upn], "{base}");
    }
}

#[test]
fn only_a_group_that_needs_a_member_keeps_its_last() {
    assert!(keeps_last_member(true, 1));
    assert!(keeps_last_member(true, 0));
    assert!(!keeps_last_member(true, 2));
    assert!(!keeps_last_member(false, 1));
}
