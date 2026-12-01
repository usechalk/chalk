//! Google accounts that already hold an address Chalk means to create, and
//! the identity marker that lets Chalk recognise its own.
//!
//! Every account Chalk creates carries a marker: one `externalIds` entry of
//! type `custom`, labelled [`MARKER_CUSTOM_TYPE`], whose value is the roster
//! user's sourcedId. When a create finds its address taken, what holds it
//! ([`Holder`]) and `[google_sync] adopt_existing` decide ([`decide`])
//! whether the sync adopts that account or records a conflict for the user.
//!
//! `formal/tla/GoogleUserSync.tla` models this: its `MarkerField`,
//! `Holders`, `Resolve` and `AdoptModes` are checked against the constants,
//! [`Holder`], [`decide`] and `AdoptExisting` by the conformance test in
//! `sync.rs`.

use std::collections::HashMap;

use chalk_model::models::google_sync::{AdoptExisting, GoogleSyncStatus};

use crate::models::{GoogleExternalId, GoogleUser};

/// The `externalIds` type of Chalk's marker.
pub const MARKER_TYPE: &str = "custom";
/// The label of Chalk's marker. A `custom` entry, not `organization` (the
/// Admin console's "Employee ID"): districts already keep their own numbers
/// there, and Chalk must neither overwrite them nor mistake one for a
/// roster identity.
pub const MARKER_CUSTOM_TYPE: &str = "chalk_sourced_id";

/// The marker Chalk writes on the account of the roster user `sourced_id`.
pub fn identity_marker(sourced_id: &str) -> GoogleExternalId {
    GoogleExternalId {
        value: sourced_id.to_string(),
        kind: MARKER_TYPE.to_string(),
        custom_type: Some(MARKER_CUSTOM_TYPE.to_string()),
    }
}

fn is_marker(id: &GoogleExternalId) -> bool {
    id.kind == MARKER_TYPE && id.custom_type.as_deref() == Some(MARKER_CUSTOM_TYPE)
}

/// Whose roster identity an account's markers name, from the point of view
/// of one roster user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker<'a> {
    /// No Chalk marker.
    None,
    /// Only this user's.
    Own,
    /// Another roster user's (the first one found that is not this user's).
    Foreign(&'a str),
}

/// The marker `account` carries, for the roster user `sourced_id`.
pub fn marker_of<'a>(account: &'a GoogleUser, sourced_id: &str) -> Marker<'a> {
    let mut found = false;
    for id in account
        .external_ids
        .iter()
        .flatten()
        .filter(|id| is_marker(id))
    {
        if id.value != sourced_id {
            return Marker::Foreign(&id.value);
        }
        found = true;
    }
    if found {
        Marker::Own
    } else {
        Marker::None
    }
}

/// The `externalIds` a write must carry so `account` holds this user's
/// marker: what it already has plus the marker, because Google replaces the
/// whole list. `None` when nothing needs writing: the marker is already
/// there, or another user's is, which is never overwritten.
pub fn external_ids_with_marker(
    account: &GoogleUser,
    sourced_id: &str,
) -> Option<Vec<GoogleExternalId>> {
    match marker_of(account, sourced_id) {
        Marker::Own | Marker::Foreign(_) => None,
        Marker::None => {
            let mut ids = account.external_ids.clone().unwrap_or_default();
            ids.push(identity_marker(sourced_id));
            Some(ids)
        }
    }
}

/// What holds the address a create is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// Nothing: the create can go ahead.
    Absent,
    /// An account carrying this user's marker: one Chalk created.
    OwnMarker,
    /// An account carrying another roster user's marker.
    ForeignMarker,
    /// An account with no marker whose primary address this is.
    Unmarked,
    /// Something that is not an account Chalk could adopt by this address:
    /// a group, or an alias of an account carrying no marker.
    Other,
}

impl Holder {
    pub const ALL: [Holder; 5] = [
        Self::Absent,
        Self::OwnMarker,
        Self::ForeignMarker,
        Self::Unmarked,
        Self::Other,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::OwnMarker => "own_marker",
            Self::ForeignMarker => "foreign_marker",
            Self::Unmarked => "unmarked",
            Self::Other => "other",
        }
    }
}

/// What a create does about its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Create,
    Adopt,
    Conflict,
}

impl Resolution {
    pub const ALL: [Resolution; 3] = [Self::Create, Self::Adopt, Self::Conflict];

    pub fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Adopt => "adopt",
            Self::Conflict => "conflict",
        }
    }

    /// The status stored for the user once this has happened.
    pub fn status_after(self) -> GoogleSyncStatus {
        match self {
            Self::Create | Self::Adopt => GoogleSyncStatus::Synced,
            Self::Conflict => GoogleSyncStatus::Conflict,
        }
    }
}

/// The adoption rule. An account Chalk marked for this user is always
/// adopted; an unmarked one only when the operator opted in to adoption by
/// address; anything else is a conflict. Chalk never moves on to another
/// address (`jdoe2@`) for a user whose planned one is taken: that would
/// give a person who already has an account a second one.
pub fn decide(holder: Holder, mode: AdoptExisting) -> Resolution {
    match (holder, mode) {
        (Holder::Absent, _) => Resolution::Create,
        (Holder::OwnMarker, _) | (Holder::Unmarked, AdoptExisting::Email) => Resolution::Adopt,
        (Holder::ForeignMarker | Holder::Unmarked | Holder::Other, _) => Resolution::Conflict,
    }
}

/// What `account` (the user account that `address` belongs to, as its
/// primary address or an alias) is to the roster user `sourced_id`.
pub fn classify(account: &GoogleUser, sourced_id: &str, address: &str) -> Holder {
    match marker_of(account, sourced_id) {
        Marker::Own => Holder::OwnMarker,
        Marker::Foreign(_) => Holder::ForeignMarker,
        Marker::None if account.primary_email.eq_ignore_ascii_case(address) => Holder::Unmarked,
        Marker::None => Holder::Other,
    }
}

/// How an existing account came to be adopted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptedBy {
    /// It carried this user's marker.
    Marker,
    /// Its address was the planned one (`adopt_existing = "email"`).
    Email,
}

impl AdoptedBy {
    pub fn name(self) -> &'static str {
        match self {
            Self::Marker => "marker",
            Self::Email => "email",
        }
    }
}

/// Why a user's create cannot go ahead. Its [`message`](Self::message) is
/// stored as the user's status reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictReason {
    /// The account carries Chalk's marker for another roster user.
    ForeignMarker { other: String },
    /// An account Chalk did not create, and adoption by address is off.
    Unmarked,
    /// An alias of another account (`Some(its primary address)`), or a
    /// group or other resource (`None`).
    NotAnAccount { primary: Option<String> },
    /// More than one account carries this user's marker.
    DuplicateMarker { accounts: Vec<String> },
}

impl ConflictReason {
    /// A stable name, for logs and tests.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ForeignMarker { .. } => "foreign_marker",
            Self::Unmarked => "unmarked",
            Self::NotAnAccount { .. } => "not_an_account",
            Self::DuplicateMarker { .. } => "duplicate_marker",
        }
    }

    /// What an operator reads: what holds `address`, and what to do.
    pub fn message(&self, address: &str) -> String {
        match self {
            Self::ForeignMarker { other } => format!(
                "{address} is the Google account Chalk manages for roster user {other}; \
                 rename one of the two accounts"
            ),
            Self::Unmarked => format!(
                "{address} is an existing Google account Chalk did not create; if it \
                 is this person's, add Chalk's marker to it or set adopt_existing = \
                 \"email\", otherwise rename it"
            ),
            Self::NotAnAccount {
                primary: Some(primary),
            } => format!("{address} is an alias of {primary}; remove the alias or rename it"),
            Self::NotAnAccount { primary: None } => format!(
                "{address} is used by a group or another Google resource; rename that resource"
            ),
            Self::DuplicateMarker { accounts } => format!(
                "more than one Google account carries this user's Chalk marker ({}); \
                 remove it from all but one",
                accounts.join(", ")
            ),
        }
    }
}

/// What happens about an address something already holds.
#[derive(Debug, Clone)]
pub enum Taken {
    Adopt {
        account: Box<GoogleUser>,
        by: AdoptedBy,
    },
    Conflict(ConflictReason),
}

/// What a create does.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// The address is free.
    Create,
    Taken(Taken),
}

/// Settle an address that is taken: by the user account `account`, or by
/// no user account (`None`: a group, say). This is also how a create that
/// got a 409 settles, after reading the address back.
pub fn settle_taken(
    account: Option<&GoogleUser>,
    sourced_id: &str,
    address: &str,
    mode: AdoptExisting,
) -> Taken {
    let Some(account) = account else {
        return Taken::Conflict(ConflictReason::NotAnAccount { primary: None });
    };
    let holder = classify(account, sourced_id, address);
    match decide(holder, mode) {
        Resolution::Adopt => Taken::Adopt {
            account: Box::new(account.clone()),
            by: if holder == Holder::OwnMarker {
                AdoptedBy::Marker
            } else {
                AdoptedBy::Email
            },
        },
        // `classify` never answers `Absent`: something does hold it.
        Resolution::Create | Resolution::Conflict => {
            Taken::Conflict(match marker_of(account, sourced_id) {
                Marker::Foreign(other) => ConflictReason::ForeignMarker {
                    other: other.to_string(),
                },
                _ if holder == Holder::Unmarked => ConflictReason::Unmarked,
                _ => ConflictReason::NotAnAccount {
                    primary: Some(account.primary_email.clone()),
                },
            })
        }
    }
}

/// The customer's user accounts, listed once per run, indexed by every
/// address they answer to and by the marker they carry.
#[derive(Debug, Default)]
pub struct Directory {
    accounts: Vec<GoogleUser>,
    by_address: HashMap<String, usize>,
    by_marker: HashMap<String, Vec<usize>>,
}

impl Directory {
    pub fn new(accounts: Vec<GoogleUser>) -> Self {
        let mut by_address = HashMap::new();
        let mut by_marker: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, account) in accounts.iter().enumerate() {
            for address in std::iter::once(&account.primary_email)
                .chain(&account.aliases)
                .chain(&account.non_editable_aliases)
            {
                by_address.insert(address.to_lowercase(), i);
            }
            for id in account
                .external_ids
                .iter()
                .flatten()
                .filter(|id| is_marker(id))
            {
                let holders = by_marker.entry(id.value.clone()).or_default();
                if !holders.contains(&i) {
                    holders.push(i);
                }
            }
        }
        Self {
            accounts,
            by_address,
            by_marker,
        }
    }

    /// The account `address` belongs to, as its primary address or an alias.
    pub fn account_at(&self, address: &str) -> Option<&GoogleUser> {
        self.by_address
            .get(&address.to_lowercase())
            .map(|&i| &self.accounts[i])
    }

    /// What a create of `address` for the roster user `sourced_id` does. An
    /// account carrying the user's marker is theirs wherever it is (an
    /// administrator may have renamed it), so it is looked for first.
    pub fn resolve(&self, sourced_id: &str, address: &str, mode: AdoptExisting) -> Outcome {
        let taken = match self.by_marker.get(sourced_id).map(Vec::as_slice) {
            Some([one]) => settle_taken(Some(&self.accounts[*one]), sourced_id, address, mode),
            Some(many) if many.len() > 1 => Taken::Conflict(ConflictReason::DuplicateMarker {
                accounts: many
                    .iter()
                    .map(|&i| self.accounts[i].primary_email.clone())
                    .collect(),
            }),
            _ => match self.account_at(address) {
                None => return Outcome::Create,
                account => settle_taken(account, sourced_id, address, mode),
            },
        };
        Outcome::Taken(taken)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::GoogleUserName;

    fn account(email: &str, ids: &[GoogleExternalId]) -> GoogleUser {
        GoogleUser {
            primary_email: email.to_string(),
            name: GoogleUserName {
                given_name: "J".into(),
                family_name: "Doe".into(),
            },
            id: Some(format!("id-{email}")),
            external_ids: (!ids.is_empty()).then(|| ids.to_vec()),
            ..Default::default()
        }
    }

    fn employee_id(value: &str) -> GoogleExternalId {
        GoogleExternalId {
            value: value.into(),
            kind: "organization".into(),
            custom_type: None,
        }
    }

    #[test]
    fn the_marker_is_a_custom_external_id_holding_the_sourced_id() {
        assert_eq!(
            serde_json::to_value(identity_marker("u-17")).unwrap(),
            serde_json::json!({"value": "u-17", "type": "custom", "customType": "chalk_sourced_id"})
        );
    }

    #[test]
    fn marker_of_reads_own_foreign_and_none() {
        let own = account("a@x", &[identity_marker("u1")]);
        let other = account("a@x", &[identity_marker("u2")]);
        let both = account("a@x", &[identity_marker("u1"), identity_marker("u2")]);
        assert_eq!(marker_of(&own, "u1"), Marker::Own);
        assert_eq!(marker_of(&other, "u1"), Marker::Foreign("u2"));
        assert_eq!(marker_of(&both, "u1"), Marker::Foreign("u2"));
        // An Employee ID equal to the sourcedId is the district's, not ours.
        assert_eq!(
            marker_of(&account("a@x", &[employee_id("u1")]), "u1"),
            Marker::None
        );
        assert_eq!(marker_of(&account("a@x", &[]), "u1"), Marker::None);
    }

    #[test]
    fn adding_the_marker_keeps_the_ids_the_account_already_has() {
        let acct = account("a@x", &[employee_id("E-9")]);
        assert_eq!(
            external_ids_with_marker(&acct, "u1"),
            Some(vec![employee_id("E-9"), identity_marker("u1")])
        );
        // Nothing to write when it is there, and never over another's.
        assert_eq!(
            external_ids_with_marker(&account("a@x", &[identity_marker("u1")]), "u1"),
            None
        );
        assert_eq!(
            external_ids_with_marker(&account("a@x", &[identity_marker("u2")]), "u1"),
            None
        );
    }

    #[test]
    fn decide_adopts_by_address_only_when_opted_in() {
        use AdoptExisting::{Email, Marker as ByMarker};
        assert_eq!(decide(Holder::Absent, ByMarker), Resolution::Create);
        assert_eq!(decide(Holder::OwnMarker, ByMarker), Resolution::Adopt);
        assert_eq!(decide(Holder::Unmarked, ByMarker), Resolution::Conflict);
        assert_eq!(decide(Holder::Unmarked, Email), Resolution::Adopt);
        for mode in AdoptExisting::ALL {
            assert_eq!(decide(Holder::ForeignMarker, mode), Resolution::Conflict);
            assert_eq!(decide(Holder::Other, mode), Resolution::Conflict);
        }
    }

    #[test]
    fn classify_tells_an_alias_from_the_primary_address() {
        let acct = GoogleUser {
            aliases: vec!["jdoe@x".into()],
            ..account("john.doe@x", &[])
        };
        assert_eq!(classify(&acct, "u1", "JOHN.DOE@x"), Holder::Unmarked);
        assert_eq!(classify(&acct, "u1", "jdoe@x"), Holder::Other);
        let marked = GoogleUser {
            aliases: vec!["jdoe@x".into()],
            ..account("john.doe@x", &[identity_marker("u1")])
        };
        assert_eq!(classify(&marked, "u1", "jdoe@x"), Holder::OwnMarker);
        assert_eq!(classify(&marked, "u2", "jdoe@x"), Holder::ForeignMarker);
    }

    #[test]
    fn settle_taken_names_the_reason_for_each_conflict() {
        let mode = AdoptExisting::Marker;
        let reason = |acct: Option<&GoogleUser>, address: &str| match settle_taken(
            acct, "u1", address, mode,
        ) {
            Taken::Conflict(r) => r,
            other => panic!("expected a conflict, got {other:?}"),
        };
        assert_eq!(
            reason(Some(&account("jdoe@x", &[identity_marker("u2")])), "jdoe@x"),
            ConflictReason::ForeignMarker { other: "u2".into() }
        );
        assert_eq!(
            reason(Some(&account("jdoe@x", &[])), "jdoe@x"),
            ConflictReason::Unmarked
        );
        assert_eq!(
            reason(Some(&account("john.doe@x", &[])), "jdoe@x"),
            ConflictReason::NotAnAccount {
                primary: Some("john.doe@x".into())
            }
        );
        assert_eq!(
            reason(None, "jdoe@x"),
            ConflictReason::NotAnAccount { primary: None }
        );
        let message = ConflictReason::Unmarked.message("jdoe@x");
        assert!(message.contains("jdoe@x") && message.contains("adopt_existing"));
    }

    #[test]
    fn settle_taken_says_how_an_account_was_adopted() {
        let by = |acct: &GoogleUser, mode| match settle_taken(Some(acct), "u1", "jdoe@x", mode) {
            Taken::Adopt { by, account } => {
                assert_eq!(account.primary_email, acct.primary_email);
                by
            }
            other => panic!("expected an adoption, got {other:?}"),
        };
        let marked = account("jdoe@x", &[identity_marker("u1")]);
        assert_eq!(by(&marked, AdoptExisting::Marker), AdoptedBy::Marker);
        assert_eq!(by(&marked, AdoptExisting::Email), AdoptedBy::Marker);
        assert_eq!(
            by(&account("jdoe@x", &[]), AdoptExisting::Email),
            AdoptedBy::Email
        );
    }

    #[test]
    fn the_directory_finds_a_marked_account_wherever_it_is() {
        // Renamed by an administrator: the planned address is free, but the
        // account Chalk made for u1 lives on under another name.
        let dir = Directory::new(vec![
            account("jim.doe@x", &[identity_marker("u1")]),
            account("other@x", &[]),
        ]);
        match dir.resolve("u1", "jdoe@x", AdoptExisting::Marker) {
            Outcome::Taken(Taken::Adopt { account, by }) => {
                assert_eq!(account.primary_email, "jim.doe@x");
                assert_eq!(by, AdoptedBy::Marker);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            dir.resolve("u2", "jdoe@x", AdoptExisting::Marker),
            Outcome::Create
        ));
    }

    #[test]
    fn the_directory_indexes_aliases_case_insensitively() {
        let dir = Directory::new(vec![GoogleUser {
            aliases: vec!["JDoe@x".into()],
            non_editable_aliases: vec!["jdoe@x.test-google-a.com".into()],
            ..account("john.doe@x", &[])
        }]);
        for address in ["jdoe@X", "John.Doe@x", "jdoe@x.test-google-a.com"] {
            assert_eq!(
                dir.account_at(address).map(|a| a.primary_email.as_str()),
                Some("john.doe@x"),
                "{address}"
            );
        }
        assert!(matches!(
            dir.resolve("u1", "jdoe@x", AdoptExisting::Email),
            Outcome::Taken(Taken::Conflict(ConflictReason::NotAnAccount { .. }))
        ));
    }

    #[test]
    fn two_accounts_with_one_users_marker_are_a_conflict() {
        let dir = Directory::new(vec![
            account("a@x", &[identity_marker("u1")]),
            account("b@x", &[identity_marker("u1")]),
        ]);
        match dir.resolve("u1", "a@x", AdoptExisting::Email) {
            Outcome::Taken(Taken::Conflict(reason)) => {
                assert_eq!(reason.code(), "duplicate_marker");
                assert!(reason.message("a@x").contains("a@x, b@x"));
            }
            other => panic!("{other:?}"),
        }
    }
}
