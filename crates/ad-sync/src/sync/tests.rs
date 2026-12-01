//! AD sync engine tests against an in-memory directory and a real
//! sqlite-memory repository: the plans of formal/tla/AdAccountLifecycle.tla
//! run end to end, including their partial failures, the role groups, name
//! allocation (AdUsernameAllocation) and the run claim (DirectorySyncRun).

use super::*;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use chalk_core::config::{
    AdConnectionConfig, AdGroupConfig, AdOuMappingConfig, AdPasswordConfig, AdSyncOptions,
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

use crate::ou::split_rdn;

// ---------------------------------------------------------------------------
// An in-memory directory with AD's addressing rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Entry {
    dn: String,
    sam: String,
    enabled: bool,
    password: String,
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
    state: Arc<Mutex<DirState>>,
}

impl FakeDir {
    fn new() -> Self {
        Self {
            base: "DC=example,DC=com".into(),
            state: Arc::new(Mutex::new(DirState::default())),
        }
    }

    fn fail_next(&self, op: &'static str, times: usize) {
        self.state.lock().unwrap().failures.insert(op, times);
    }

    fn check(&self, op: &'static str, dn: &str) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.log.push(format!("{op} {dn}"));
        if let Some(n) = st.failures.get_mut(op) {
            if *n > 0 {
                *n -= 1;
                return Err(ChalkError::AdSync(format!("{op}: injected failure")));
            }
        }
        Ok(())
    }

    /// An account Chalk did not create.
    fn seed(&self, dn: &str, sam: &str) {
        self.state.lock().unwrap().entries.insert(
            normalize_dn(dn),
            Entry {
                dn: dn.into(),
                sam: sam.into(),
                enabled: true,
                password: String::new(),
                attrs: BTreeMap::new(),
            },
        );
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

    fn entry_by_sam(&self, sam: &str) -> Option<Entry> {
        self.state
            .lock()
            .unwrap()
            .entries
            .values()
            .find(|e| e.sam == sam)
            .cloned()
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
}

#[async_trait]
impl Directory for FakeDir {
    fn base_dn(&self) -> &str {
        &self.base
    }

    async fn ensure_ou_exists(&self, ou_dn: &str) -> Result<()> {
        self.check("ensure_ou", ou_dn)?;
        let mut st = self.state.lock().unwrap();
        for dn in crate::ou::ou_chain(ou_dn, &self.base) {
            st.ous.insert(normalize_dn(&dn));
        }
        Ok(())
    }

    async fn create_user(&self, user: &AdUserAttrs, password: &str) -> Result<CreateOutcome> {
        self.check("create", &user.dn)?;
        let mut st = self.state.lock().unwrap();
        let sam_taken = st
            .entries
            .values()
            .any(|e| e.sam.eq_ignore_ascii_case(&user.sam_account_name));
        if sam_taken || st.entries.contains_key(&normalize_dn(&user.dn)) {
            return Ok(CreateOutcome::NameTaken);
        }
        let mut attrs = BTreeMap::new();
        if let Some(mail) = &user.email {
            attrs.insert("mail".to_string(), vec![mail.clone()]);
        }
        st.entries.insert(
            normalize_dn(&user.dn),
            Entry {
                dn: user.dn.clone(),
                sam: user.sam_account_name.clone(),
                enabled: user.user_account_control == 512,
                password: password.to_string(),
                attrs,
            },
        );
        Ok(CreateOutcome::Created)
    }

    async fn modify_user(&self, dn: &str, mods: Vec<(String, Vec<String>)>) -> Result<()> {
        self.check("modify", dn)?;
        let mut st = self.state.lock().unwrap();
        let entry = st
            .entries
            .get_mut(&normalize_dn(dn))
            .ok_or_else(|| Self::missing(dn))?;
        for (attr, values) in mods {
            if values.is_empty() {
                entry.attrs.remove(&attr);
            } else {
                entry.attrs.insert(attr, values);
            }
        }
        Ok(())
    }

    async fn enable_user(&self, dn: &str) -> Result<()> {
        self.check("enable", dn)?;
        let mut st = self.state.lock().unwrap();
        let entry = st
            .entries
            .get_mut(&normalize_dn(dn))
            .ok_or_else(|| Self::missing(dn))?;
        entry.enabled = true;
        Ok(())
    }

    async fn disable_user(&self, dn: &str) -> Result<()> {
        self.check("disable", dn)?;
        let mut st = self.state.lock().unwrap();
        let entry = st
            .entries
            .get_mut(&normalize_dn(dn))
            .ok_or_else(|| Self::missing(dn))?;
        entry.enabled = false;
        Ok(())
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
        // Group membership is a linked attribute: it follows the move.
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
        let mut st = self.state.lock().unwrap();
        st.entries
            .remove(&normalize_dn(dn))
            .ok_or_else(|| Self::missing(dn))?;
        for members in st.groups.values_mut() {
            members.retain(|m| !dn_eq(m, dn));
        }
        Ok(())
    }

    async fn group_exists(&self, dn: &str) -> Result<bool> {
        self.check("group_exists", dn)?;
        Ok(self
            .state
            .lock()
            .unwrap()
            .groups
            .contains_key(&normalize_dn(dn)))
    }

    async fn create_group(&self, dn: &str, _name: &str) -> Result<()> {
        self.check("create_group", dn)?;
        self.state
            .lock()
            .unwrap()
            .groups
            .insert(normalize_dn(dn), Vec::new());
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
        let mut st = self.state.lock().unwrap();
        let members = st
            .groups
            .get_mut(&normalize_dn(group_dn))
            .ok_or_else(|| Self::missing(group_dn))?;
        let before = members.len();
        members.retain(|m| !dn_eq(m, user_dn));
        if members.len() == before {
            return Err(ChalkError::AdSync("noSuchAttribute".into()));
        }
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
const RETIRED_OU: &str = "OU=Retired,DC=example,DC=com";
const STUDENTS_GROUP: &str = "CN=Students,OU=Groups,DC=example,DC=com";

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

fn config() -> AdSyncConfig {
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
    }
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
// Lifecycle, end to end
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_first_sync_creates_the_account_and_records_it() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let st = provisioned(&repo, &dir, &config(), &student("u1", "Ann", "Lee")).await;
    assert_eq!(st.ad_dn, format!("CN=Ann Lee,{STUDENT_OU}"));
    assert_eq!(st.ad_ou, STUDENT_OU);
    assert_eq!(st.ad_sam_account_name, "alee");
    assert_eq!(st.sync_status, AdSyncStatus::Synced);
    let entry = dir.entry(&st.ad_dn).unwrap();
    assert!(entry.enabled);
    assert_eq!(
        st.initial_password.as_deref(),
        Some(entry.password.as_str())
    );
    let run = repo.get_latest_ad_sync_run().await.unwrap().unwrap();
    assert_eq!(run.status, AdSyncRunStatus::Completed);
    assert_eq!(run.users_created, 1);
}

/// Regression: move_to_ou disabled the PRE-move DN, so the disable failed
/// every run and the state kept pointing at a DN that no longer existed.
#[tokio::test]
async fn move_to_ou_disables_the_moved_account_and_records_where_it_is() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let mut cfg = config();
    cfg.options.deprovision_action = "move_to_ou".into();
    cfg.options.deprovision_ou = Some("/Retired".into());
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;

    let summary = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_disabled, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.sync_status, AdSyncStatus::Disabled);
    assert_eq!(st.ad_ou, RETIRED_OU);
    assert_eq!(st.ad_dn, format!("CN=Ann Lee,{RETIRED_OU}"));
    let entry = dir
        .entry(&st.ad_dn)
        .expect("the account is in the retired OU");
    assert!(!entry.enabled);
}

/// A departure interrupted after its move records the new DN at once, so the
/// retry disables the account where it now is.
#[tokio::test]
async fn an_interrupted_departure_resumes_at_the_moved_dn() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let mut cfg = config();
    cfg.options.deprovision_action = "move_to_ou".into();
    cfg.options.deprovision_ou = Some("/Retired".into());
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;

    dir.fail_next("disable", 1);
    let first = engine(&repo, &dir, cfg.clone())
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(first.errors, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.ad_ou, RETIRED_OU, "the move is recorded");
    assert_eq!(st.sync_status, AdSyncStatus::Synced, "the disable is not");

    let second = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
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
#[tokio::test]
async fn a_user_back_before_the_retry_is_moved_home() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let mut cfg = config();
    cfg.options.deprovision_action = "move_to_ou".into();
    cfg.options.deprovision_ou = Some("/Retired".into());
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;
    dir.fail_next("disable", 1);
    engine(&repo, &dir, cfg.clone())
        .run_sync(false, false)
        .await
        .unwrap();

    repo.upsert_user(&ann).await.unwrap(); // back, unchanged
    let summary = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_updated, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.ad_ou, STUDENT_OU);
    assert!(
        dir.entry(&format!("CN=Ann Lee,{STUDENT_OU}"))
            .unwrap()
            .enabled
    );
}

/// Regression: a user who came back after being disabled was marked synced
/// (or left alone) with the account still disabled.
#[tokio::test]
async fn a_returning_user_is_re_enabled() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let cfg = config();
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;
    engine(&repo, &dir, cfg.clone())
        .run_sync(false, false)
        .await
        .unwrap();
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.sync_status, AdSyncStatus::Disabled);
    assert!(!dir.entry(&st.ad_dn).unwrap().enabled);

    repo.upsert_user(&ann).await.unwrap();
    let summary = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_updated, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.sync_status, AdSyncStatus::Synced);
    assert!(dir.entry(&st.ad_dn).unwrap().enabled, "sign-in is back on");
}

#[tokio::test]
async fn a_user_returning_from_the_retired_ou_is_moved_back_and_enabled() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let mut cfg = config();
    cfg.options.deprovision_action = "move_to_ou".into();
    cfg.options.deprovision_ou = Some("/Retired".into());
    let ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;
    engine(&repo, &dir, cfg.clone())
        .run_sync(false, false)
        .await
        .unwrap();

    repo.upsert_user(&ann).await.unwrap();
    engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.ad_ou, STUDENT_OU);
    assert_eq!(st.sync_status, AdSyncStatus::Synced);
    assert!(dir.entry(&st.ad_dn).unwrap().enabled);
}

/// With the delete action the state goes with the account, so a returning
/// user is provisioned afresh instead of being "re-enabled" at a DN that no
/// longer exists.
#[tokio::test]
async fn delete_forgets_the_account_and_a_return_recreates_it() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let mut cfg = config();
    cfg.options.deprovision_action = "delete".into();
    let ann = student("u1", "Ann", "Lee");
    let first = provisioned(&repo, &dir, &cfg, &ann).await;
    depart(&repo, &ann).await;
    let summary = engine(&repo, &dir, cfg.clone())
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.users_disabled, 1);
    assert!(dir.entry(&first.ad_dn).is_none());
    assert!(state(&repo, "u1").await.is_none());

    repo.upsert_user(&ann).await.unwrap();
    let summary = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.users_created, 1);
    let st = state(&repo, "u1").await.unwrap();
    assert!(dir.entry(&st.ad_dn).unwrap().enabled);
}

#[tokio::test]
async fn a_changed_user_is_modified_and_moved_and_a_removed_email_is_cleared() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let cfg = config();
    let mut ann = student("u1", "Ann", "Lee");
    provisioned(&repo, &dir, &cfg, &ann).await;
    ann.grades = vec!["10".into()];
    ann.email = None;
    repo.upsert_user(&ann).await.unwrap();

    let summary = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_updated, 1);
    let st = state(&repo, "u1").await.unwrap();
    let grade10 = "OU=10,OU=Lincoln HS,OU=Students,DC=example,DC=com";
    assert_eq!(st.ad_ou, grade10);
    assert_eq!(st.ad_dn, format!("CN=Ann Lee,{grade10}"));
    let entry = dir.entry(&st.ad_dn).unwrap();
    assert!(
        !entry.attrs.contains_key("mail"),
        "the stale address is gone"
    );
    assert_eq!(st.field_hash, compute_field_hash(&ann));
}

/// A comma in a name used to break both the move (the RDN was cut at the
/// escaped comma) and the recorded DN.
#[tokio::test]
async fn a_name_with_a_comma_moves_intact() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let cfg = config();
    let mut jr = student("u1", "Sam", "Hill, Jr.");
    let st = provisioned(&repo, &dir, &cfg, &jr).await;
    assert_eq!(split_rdn(&st.ad_dn).0, "CN=Sam Hill\\, Jr.");
    jr.grades = vec!["10".into()];
    repo.upsert_user(&jr).await.unwrap();
    let summary = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(
        st.ad_dn,
        "CN=Sam Hill\\, Jr.,OU=10,OU=Lincoln HS,OU=Students,DC=example,DC=com"
    );
    assert!(dir.entry(&st.ad_dn).is_some());
}

/// Regression: `{school}` was filled with the org's sourcedId, so OUs were
/// named after opaque ids. It is the school's name now; an org with no name
/// falls back to its id, and a `/` in a name cannot add an OU level.
#[tokio::test]
async fn the_school_placeholder_is_the_school_name() {
    let repo = repo().await;
    let dir = FakeDir::new();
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
    let summary = engine(&repo, &dir, config())
        .run_sync(false, false)
        .await
        .unwrap();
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
/// the second create failed on every run, forever.
#[tokio::test]
async fn two_students_with_one_name_both_get_accounts() {
    let repo = repo().await;
    let dir = FakeDir::new();
    repo.upsert_user(&student("u1", "Maria", "Garcia"))
        .await
        .unwrap();
    repo.upsert_user(&student("u2", "Maria", "Garcia"))
        .await
        .unwrap();
    let summary = engine(&repo, &dir, config())
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_created, 2);
    let a = state(&repo, "u1").await.unwrap();
    let b = state(&repo, "u2").await.unwrap();
    assert_ne!(a.ad_dn, b.ad_dn);
    assert_ne!(a.ad_sam_account_name, b.ad_sam_account_name);
    let dns: BTreeSet<String> = [a.ad_dn, b.ad_dn].into();
    assert!(dns.contains(&format!("CN=Maria Garcia,{STUDENT_OU}")));
    assert!(dns.contains(&format!("CN=Maria Garcia (mgarcia2),{STUDENT_OU}")));
}

/// Regression: a sAMAccountName already held by an account Chalk does not
/// manage failed the create on every run; now the next name is tried.
#[tokio::test]
async fn a_name_held_by_an_unmanaged_account_is_skipped() {
    let repo = repo().await;
    let dir = FakeDir::new();
    dir.seed("CN=Ann Lee,OU=Staff,DC=example,DC=com", "alee");
    let st = provisioned(&repo, &dir, &config(), &student("u1", "Ann", "Lee")).await;
    assert_eq!(st.ad_sam_account_name, "alee2");
    assert_eq!(st.ad_dn, format!("CN=Ann Lee (alee2),{STUDENT_OU}"));
    let unmanaged = dir.entry("CN=Ann Lee,OU=Staff,DC=example,DC=com").unwrap();
    assert!(unmanaged.enabled, "untouched");
}

#[tokio::test]
async fn a_user_gives_up_after_max_create_attempts() {
    let repo = repo().await;
    let dir = FakeDir::new();
    dir.seed("CN=x1,DC=example,DC=com", "alee");
    for n in 2..=MAX_CREATE_ATTEMPTS {
        dir.seed(&format!("CN=x{n},DC=example,DC=com"), &format!("alee{n}"));
    }
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let summary = engine(&repo, &dir, config())
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 1);
    assert!(summary
        .error_details
        .unwrap()
        .contains("no free account name"));
    assert!(state(&repo, "u1").await.is_none());
    let creates = dir.log().iter().filter(|l| l.starts_with("create")).count();
    assert_eq!(creates, MAX_CREATE_ATTEMPTS as usize);
}

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

/// Regression: `{birthYear}` (the documented example) always resolved to "".
#[tokio::test]
async fn the_birth_year_comes_from_demographics() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let mut cfg = config();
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
    engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    let st = state(&repo, "u1").await.unwrap();
    assert_eq!(st.initial_password.as_deref(), Some("Lee2011!"));
    assert_eq!(dir.entry(&st.ad_dn).unwrap().password, "Lee2011!");
}

/// Regression: an unknown placeholder became part of every password.
#[tokio::test]
async fn an_unknown_password_placeholder_fails_the_run_before_any_change() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let mut cfg = config();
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
#[tokio::test]
async fn groups_keep_unmanaged_members_and_take_new_accounts_at_once() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let helpdesk = "CN=Helpdesk,OU=IT,DC=example,DC=com";
    dir.seed(helpdesk, "helpdesk");
    dir.seed_group(STUDENTS_GROUP, &[helpdesk]);
    let st = provisioned(
        &repo,
        &dir,
        &with_groups(config()),
        &student("u1", "Ann", "Lee"),
    )
    .await;

    let members = dir.members(STUDENTS_GROUP);
    assert!(
        members.iter().any(|m| dn_eq(m, helpdesk)),
        "kept: {members:?}"
    );
    assert!(
        members.iter().any(|m| dn_eq(m, &st.ad_dn)),
        "added in the same run: {members:?}"
    );
}

#[tokio::test]
async fn a_departed_account_leaves_the_group_and_a_moved_one_stays() {
    let repo = repo().await;
    let dir = FakeDir::new();
    let cfg = with_groups(config());
    let mut ann = student("u1", "Ann", "Lee");
    let ben = student("u2", "Ben", "Ode");
    repo.upsert_user(&ben).await.unwrap();
    provisioned(&repo, &dir, &cfg, &ann).await;
    assert_eq!(dir.members(STUDENTS_GROUP).len(), 2);

    // Ann changes grade (moves); Ben leaves.
    ann.grades = vec!["10".into()];
    repo.upsert_user(&ann).await.unwrap();
    depart(&repo, &ben).await;
    let summary = engine(&repo, &dir, cfg)
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    let members = dir.members(STUDENTS_GROUP);
    let ann_dn = state(&repo, "u1").await.unwrap().ad_dn;
    assert_eq!(members.len(), 1, "{members:?}");
    assert!(dn_eq(&members[0], &ann_dn));
}

// ---------------------------------------------------------------------------
// The run claim
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_second_sync_is_refused_while_one_is_running() {
    let repo = repo().await;
    let dir = FakeDir::new();
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let held = repo
        .claim_ad_sync_run(false, Utc::now() - Duration::hours(1))
        .await
        .unwrap()
        .expect("first claim");
    let err = engine(&repo, &dir, config())
        .run_sync(false, false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");
    assert!(dir.log().is_empty(), "the refused run touched nothing");
    let runs = repo.list_ad_sync_runs(10).await.unwrap();
    assert_eq!(runs.len(), 1, "no second row");
    assert_eq!(runs[0].id, held.id);
}

#[tokio::test]
async fn a_stale_running_row_is_abandoned_and_the_sync_proceeds() {
    let repo = repo().await;
    let dir = FakeDir::new();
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
    let summary = engine(&repo, &dir, config())
        .run_sync(false, false)
        .await
        .unwrap();
    assert_eq!(summary.users_created, 1);
}

#[tokio::test]
async fn a_dry_run_counts_and_touches_nothing() {
    let repo = repo().await;
    let dir = FakeDir::new();
    repo.upsert_user(&student("u1", "Ann", "Lee"))
        .await
        .unwrap();
    let summary = engine(&repo, &dir, with_groups(config()))
        .run_sync(true, false)
        .await
        .unwrap();
    assert_eq!(summary.users_created, 1);
    assert!(dir.log().is_empty());
    assert!(state(&repo, "u1").await.is_none());
    assert!(dir.entry_by_sam("alee").is_none());
}
