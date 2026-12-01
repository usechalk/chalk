//! Every `chalk_core::…` path the workspace names still resolves.
//!
//! chalk-core is a facade over chalk-model, chalk-db and chalk-services. Code
//! outside this repository depends on chalk-core (and chalk-console,
//! chalk-idp, chalk-google-sync) by these paths, including implementing the
//! repository traits for its own types, so a re-export that goes missing or
//! turns into a copy is a breaking change. The list was derived with
//!
//!     grep -rhoE 'chalk_core::[a-zA-Z_:]+' crates | sed -E 's/:+$//' | sort -u
//!
//! (associated items, which `use` cannot name, are referenced as values),
//! before google-sync, ad-sync and agent moved to chalk-model paths. The
//! list only grows: never delete an entry, since code outside this
//! repository may still name it. `every_path_the_workspace_names_is_listed`
//! fails when code here names a `chalk_core::` path that is not listed yet.
#![allow(unused_imports)]

use chalk_core::analytics as _;
use chalk_core::analytics::AnalyticsEvent as _;
use chalk_core::analytics::AnalyticsSink as _;
use chalk_core::asset_csv as _;
use chalk_core::asset_csv::escape_cell as _;
use chalk_core::asset_csv::header as _;
use chalk_core::asset_csv::row as _;
use chalk_core::asset_csv::CsvRowError as _;
use chalk_core::asset_csv::IMPORTABLE_COLUMNS as _;
use chalk_core::attachments as _;
use chalk_core::attachments::check as _;
use chalk_core::attachments::default_root as _;
use chalk_core::attachments::digest as _;
use chalk_core::attachments::sniff as _;
use chalk_core::attachments::AttachmentStore as _;
use chalk_core::attachments::MAX_ATTACHMENTS_PER_MESSAGE as _;
use chalk_core::attachments::MAX_ATTACHMENT_BYTES as _;
use chalk_core::auth as _;
use chalk_core::auth::hash_password as _;
use chalk_core::auth::verify_password as _;
use chalk_core::change_commit as _;
use chalk_core::change_commit::commit_change_set as _;
use chalk_core::change_commit::rearm_for_retry as _;
use chalk_core::change_commit::CommitJobPayload as _;
use chalk_core::change_plan as _;
use chalk_core::change_plan::PlannedChange::SyncAnnotations as _;
use chalk_core::change_plan::MAX_PLAN_ITEMS as _;
use chalk_core::config as _;
use chalk_core::config::default_data_dir as _;
use chalk_core::config::is_http_url as _;
use chalk_core::config::AdGroupConfig as _;
use chalk_core::config::AdPasswordConfig as _;
use chalk_core::config::AdSyncConfig as _;
use chalk_core::config::ChalkConfig as _;
use chalk_core::config::DatabaseDriver as _;
use chalk_core::config::DatabaseDriver::Postgres as _;
use chalk_core::config::DatabaseDriver::Sqlite as _;
use chalk_core::config::DeviceSyncConfig as _;
use chalk_core::config::DirectoryKind as _;
use chalk_core::config::EntraConfig as _;
use chalk_core::config::GoogleSyncConfig as _;
use chalk_core::config::IntuneConfig as _;
use chalk_core::config::JamfConfig as _;
use chalk_core::config::ModulesConfig as _;
use chalk_core::config::OuMappingConfig as _;
use chalk_core::config::SisProvider as _;
use chalk_core::config::SisProvider::InfiniteCampus as _;
use chalk_core::config::SisProvider::PowerSchool as _;
use chalk_core::connectors as _;
use chalk_core::connectors::infinite_campus::InfiniteCampusConnector as _;
use chalk_core::connectors::infinite_campus::PROVIDER_NAME as _;
use chalk_core::connectors::oneroster_csv::OneRosterCsvConnector as _;
use chalk_core::connectors::oneroster_csv::PROVIDER_NAME as _;
use chalk_core::connectors::powerschool::PowerSchoolConnector as _;
use chalk_core::connectors::powerschool::PROVIDER_NAME as _;
use chalk_core::connectors::skyward::SkywardConnector as _;
use chalk_core::connectors::skyward::PROVIDER_NAME as _;
use chalk_core::connectors::SisConnector as _;
use chalk_core::connectors::SyncPayload as _;
use chalk_core::cookies as _;
use chalk_core::crypto as _;
use chalk_core::csv_import::plan_csv_import as _;
use chalk_core::csv_import::CsvImportPlan as _;
use chalk_core::db::postgres::PostgresRepository as _;
use chalk_core::db::repository as _;
use chalk_core::db::repository::fetch_window as _;
use chalk_core::db::repository::AccessTokenRepository as _;
use chalk_core::db::repository::AdSyncRunRepository as _;
use chalk_core::db::repository::AdSyncStateRepository as _;
use chalk_core::db::repository::AdminAuditRepository as _;
use chalk_core::db::repository::AdminSessionRepository as _;
use chalk_core::db::repository::ApiTokenRepository as _;
use chalk_core::db::repository::AssetEventRepository as _;
use chalk_core::db::repository::AssetGuard as _;
use chalk_core::db::repository::AssetReportRepository as _;
use chalk_core::db::repository::AssetRepository as _;
use chalk_core::db::repository::AttestationRepository as _;
use chalk_core::db::repository::CannedResponseRepository as _;
use chalk_core::db::repository::ChalkRepository as _;
use chalk_core::db::repository::ChangeSetRepository as _;
use chalk_core::db::repository::ChargeRepository as _;
use chalk_core::db::repository::ConfigRepository as _;
use chalk_core::db::repository::ConsoleUserRepository as _;
use chalk_core::db::repository::CourseRepository as _;
use chalk_core::db::repository::CsatRepository as _;
use chalk_core::db::repository::CustodyRepository as _;
use chalk_core::db::repository::DashboardShareRepository as _;
use chalk_core::db::repository::DeviceConfigRecord as _;
use chalk_core::db::repository::EntraSyncRunRepository as _;
use chalk_core::db::repository::EntraSyncStateRepository as _;
use chalk_core::db::repository::ExternalIdRepository as _;
use chalk_core::db::repository::GoogleDeviceSyncRepository as _;
use chalk_core::db::repository::ItemRepository as _;
use chalk_core::db::repository::JobRepository as _;
use chalk_core::db::repository::KbRepository as _;
use chalk_core::db::repository::OidcCodeRepository as _;
use chalk_core::db::repository::OrgRepository as _;
use chalk_core::db::repository::PasswordRepository as _;
use chalk_core::db::repository::PermissionSetRepository as _;
use chalk_core::db::repository::PortalSessionRepository as _;
use chalk_core::db::repository::ProcurementRepository as _;
use chalk_core::db::repository::RepairRepository as _;
use chalk_core::db::repository::RoutingRuleRepository as _;
use chalk_core::db::repository::SavedViewRepository as _;
use chalk_core::db::repository::SisConfigRecord as _;
use chalk_core::db::repository::SsoPartnerRepository as _;
use chalk_core::db::repository::TenantConfigRepo as _;
use chalk_core::db::repository::TicketRepository as _;
use chalk_core::db::repository::UserRepository as _;
use chalk_core::db::repository::WebhookDeliveryRepository as _;
use chalk_core::db::sealing::SealingConfigRepo as _;
use chalk_core::db::sqlite::effective_schedule as _;
use chalk_core::db::sqlite::SqliteRepository as _;
use chalk_core::db::DatabasePool as _;
use chalk_core::db::DatabasePool::Postgres as _;
use chalk_core::db::DatabasePool::Sqlite as _;
use chalk_core::email as _;
use chalk_core::email::address_from_header as _;
use chalk_core::email::looks_like_email as _;
use chalk_core::error as _;
use chalk_core::error::ChalkError as _;
use chalk_core::error::ChalkError::AdSync as _;
use chalk_core::error::ChalkError::Config as _;
use chalk_core::error::ChalkError::GoogleSync as _;
use chalk_core::error::ChalkError::Sync as _;
use chalk_core::error::ChalkError::Validation as _;
use chalk_core::error::Result as _;
use chalk_core::http::extract_client_ip as _;
use chalk_core::inbound_email as _;
use chalk_core::inbound_email::providers as _;
use chalk_core::inbound_email::subject_for_ticket as _;
use chalk_core::inbound_email::ticket_number_in_subject as _;
use chalk_core::inbound_email::DropReason as _;
use chalk_core::inbound_email::InboundAttachment as _;
use chalk_core::jobs as _;
use chalk_core::jobs::JobHandler as _;
use chalk_core::jobs::JobRunner as _;
use chalk_core::ldap::parse_ldap_uri as _;
use chalk_core::mail as _;
use chalk_core::mail::EmailMessage as _;
use chalk_core::mail::LoggingMailer as _;
use chalk_core::mail::Notifier as _;
use chalk_core::migration::classlink::parse_classlink_export as _;
use chalk_core::migration::clever::parse_clever_export as _;
use chalk_core::migration::MigrationPlan as _;
use chalk_core::migration::MigrationSource as _;
use chalk_core::models as _;
use chalk_core::models::academic_session::AcademicSession as _;
use chalk_core::models::access_token::AccessToken as _;
use chalk_core::models::ad_sync as _;
use chalk_core::models::ad_sync::AdSyncRun as _;
use chalk_core::models::ad_sync::AdSyncRunStatus as _;
use chalk_core::models::ad_sync::AdSyncRunStatus::Running as _;
use chalk_core::models::ad_sync::AdSyncStatus::Synced as _;
use chalk_core::models::ad_sync::AdSyncUserState as _;
use chalk_core::models::ad_sync::ABANDONED_RUN_DETAILS as _;
use chalk_core::models::ad_sync::DIRECTORY_SYNC_STALE_AFTER_HOURS as _;
use chalk_core::models::api_token::token_digest as _;
use chalk_core::models::api_token::ApiToken as _;
use chalk_core::models::api_token::NewApiToken as _;
use chalk_core::models::asset as _;
use chalk_core::models::asset::ActorKind as _;
use chalk_core::models::asset::ActorKind::Admin as _;
use chalk_core::models::asset::ActorKind::System as _;
use chalk_core::models::asset::Asset as _;
use chalk_core::models::asset::AssetEventFilter as _;
use chalk_core::models::asset::AssetEventType as _;
use chalk_core::models::asset::AssetEventType::Assigned as _;
use chalk_core::models::asset::AssetEventType::MovedOu as _;
use chalk_core::models::asset::AssetEventType::Repaired as _;
use chalk_core::models::asset::AssetEventType::StatusChanged as _;
use chalk_core::models::asset::AssetEventType::Unassigned as _;
use chalk_core::models::asset::AssetFilter as _;
use chalk_core::models::asset::AssetGroupCount as _;
use chalk_core::models::asset::AssetPatch as _;
use chalk_core::models::asset::AssetSort as _;
use chalk_core::models::asset::AssetSource::Manual as _;
use chalk_core::models::asset::AssetStatus as _;
use chalk_core::models::asset::AssetStatus::Active as _;
use chalk_core::models::asset::AssetStatus::Lost as _;
use chalk_core::models::asset::AssetStatus::Repair as _;
use chalk_core::models::asset::AssetType as _;
use chalk_core::models::asset::MatchState::Manual as _;
use chalk_core::models::asset::MatchState::Unmatched as _;
use chalk_core::models::asset::Patch::Clear as _;
use chalk_core::models::asset::Patch::Set as _;
use chalk_core::models::attestation as _;
use chalk_core::models::attestation::stored_note as _;
use chalk_core::models::attestation::AttestCondition::Broken as _;
use chalk_core::models::audit::AdminAuditEntry as _;
use chalk_core::models::audit::AdminSession as _;
use chalk_core::models::canned_response::CannedResponse as _;
use chalk_core::models::change_set as _;
use chalk_core::models::change_set::CommitClaim::Claimed as _;
use chalk_core::models::change_set::RemoteTarget::Google as _;
use chalk_core::models::charge as _;
use chalk_core::models::charge::outstanding_balance_cents as _;
use chalk_core::models::charge::ChargeKind as _;
use chalk_core::models::charge::ChargeKind::LossReplacement as _;
use chalk_core::models::charge::ChargeKind::RepairFee as _;
use chalk_core::models::charge::ChargeStatus as _;
use chalk_core::models::charge::ChargeStatus::SettledExternally as _;
use chalk_core::models::class::Class as _;
use chalk_core::models::common as _;
use chalk_core::models::common::wire as _;
use chalk_core::models::common::OrgType as _;
use chalk_core::models::common::OrgType::District as _;
use chalk_core::models::common::OrgType::School as _;
use chalk_core::models::common::RoleType as _;
use chalk_core::models::common::RoleType::Administrator as _;
use chalk_core::models::common::RoleType::Student as _;
use chalk_core::models::common::Status as _;
use chalk_core::models::common::Status::Active as _;
use chalk_core::models::common::Status::ToBeDeleted as _;
use chalk_core::models::console_user as _;
use chalk_core::models::console_user::normalize_console_email as _;
use chalk_core::models::console_user::validate_console_password as _;
use chalk_core::models::console_user::Actor as _;
use chalk_core::models::console_user::ConsoleRole as _;
use chalk_core::models::console_user::ConsoleUser as _;
use chalk_core::models::console_user::ConsoleUserStatus::Active as _;
use chalk_core::models::console_user::TotpState as _;
use chalk_core::models::course::Course as _;
use chalk_core::models::csat as _;
use chalk_core::models::custody as _;
use chalk_core::models::custody::CustodyRecord as _;
use chalk_core::models::demographics::Demographics as _;
use chalk_core::models::device_action as _;
use chalk_core::models::device_action::ChangeStatusAction as _;
use chalk_core::models::device_action::DeprovisionReason as _;
use chalk_core::models::device_sync as _;
use chalk_core::models::device_sync::DEVICE_SYNC_STALE_AFTER_HOURS as _;
use chalk_core::models::enrollment::Enrollment as _;
use chalk_core::models::entra as _;
use chalk_core::models::entra::EntraRunStatus as _;
use chalk_core::models::entra::EntraRunStatus::Running as _;
use chalk_core::models::entra::EntraSyncRun as _;
use chalk_core::models::entra::EntraUserState as _;
use chalk_core::models::google_sync as _;
use chalk_core::models::google_sync::AdoptExisting as _;
use chalk_core::models::google_sync::GoogleSyncRun as _;
use chalk_core::models::google_sync::GoogleSyncRunStatus as _;
use chalk_core::models::google_sync::GoogleSyncRunStatus::Completed as _;
use chalk_core::models::google_sync::GoogleSyncRunStatus::Failed as _;
use chalk_core::models::google_sync::GoogleSyncRunStatus::Running as _;
use chalk_core::models::google_sync::GoogleSyncUserState as _;
use chalk_core::models::idp as _;
use chalk_core::models::idp::AuthLogEntry as _;
use chalk_core::models::idp::AuthMethod as _;
use chalk_core::models::idp::AuthMethod::Password as _;
use chalk_core::models::idp::AuthMethod::PicturePassword as _;
use chalk_core::models::idp::AuthMethod::QrBadge as _;
use chalk_core::models::idp::AuthMethod::Saml as _;
use chalk_core::models::idp::IdpSession as _;
use chalk_core::models::idp::PicturePassword as _;
use chalk_core::models::idp::QrBadge as _;
use chalk_core::models::item as _;
use chalk_core::models::item::Item as _;
use chalk_core::models::item::ItemType::Consumable as _;
use chalk_core::models::item::StockLevel as _;
use chalk_core::models::job as _;
use chalk_core::models::job::Job as _;
use chalk_core::models::job::JobKind as _;
use chalk_core::models::job::JobKind::GoogleDeviceSync as _;
use chalk_core::models::job::NewJob as _;
use chalk_core::models::kb::KbArticle as _;
use chalk_core::models::org::Org as _;
use chalk_core::models::page as _;
use chalk_core::models::page::Page as _;
use chalk_core::models::page::PageRequest as _;
use chalk_core::models::page::SortDirection as _;
use chalk_core::models::page::SortDirection::Desc as _;
use chalk_core::models::page::MAX_PAGE_LIMIT as _;
use chalk_core::models::permission as _;
use chalk_core::models::permission::preset_for as _;
use chalk_core::models::permission::ConsoleAccess as _;
use chalk_core::models::permission::ConsoleAuthz as _;
use chalk_core::models::permission::Permission as _;
use chalk_core::models::permission::Permission::AssetsView as _;
use chalk_core::models::permission::Permission::CustodyManage as _;
use chalk_core::models::permission::Permission::CustodyView as _;
use chalk_core::models::permission::Permission::ReportsBuild as _;
use chalk_core::models::permission::Permission::TicketsView as _;
use chalk_core::models::procurement as _;
use chalk_core::models::repair::RepairRecord as _;
use chalk_core::models::report as _;
use chalk_core::models::report::AssetReport as _;
use chalk_core::models::report::ReportDimension::School as _;
use chalk_core::models::report::ReportDimension::Status as _;
use chalk_core::models::routing::best_match as _;
use chalk_core::models::routing::RoutingRule as _;
use chalk_core::models::routing::CATCH_ALL_CATEGORY as _;
use chalk_core::models::site_scope::SiteScope as _;
use chalk_core::models::site_scope::SiteScope::Schools as _;
use chalk_core::models::sso as _;
use chalk_core::models::sso::OidcAuthorizationCode as _;
use chalk_core::models::sso::PortalSession as _;
use chalk_core::models::sso::SsoAudience as _;
use chalk_core::models::sso::SsoPartner as _;
use chalk_core::models::sso::SsoPartnerSource::Database as _;
use chalk_core::models::sso::SsoPartnerSource::Toml as _;
use chalk_core::models::sso::SsoProtocol as _;
use chalk_core::models::sso::SsoProtocol::ClassLinkCompat as _;
use chalk_core::models::sso::SsoProtocol::CleverCompat as _;
use chalk_core::models::sso::SsoProtocol::Link as _;
use chalk_core::models::sso::SsoProtocol::Oidc as _;
use chalk_core::models::sso::SsoProtocol::Saml as _;
use chalk_core::models::sync as _;
use chalk_core::models::sync::sweep_warning as _;
use chalk_core::models::sync::SyncRun as _;
use chalk_core::models::sync::SyncStatus as _;
use chalk_core::models::sync::SyncStatus::Completed as _;
use chalk_core::models::sync::SyncStatus::Failed as _;
use chalk_core::models::sync::SyncStatus::Pending as _;
use chalk_core::models::sync::SyncStatus::Running as _;
use chalk_core::models::sync::UserCounts as _;
use chalk_core::models::sync::UserFilter as _;
use chalk_core::models::ticket as _;
use chalk_core::models::ticket::RequesterMatch as _;
use chalk_core::models::ticket::Ticket as _;
use chalk_core::models::ticket::TicketAttachment as _;
use chalk_core::models::ticket::TicketFilter as _;
use chalk_core::models::ticket::TicketPatch as _;
use chalk_core::models::ticket::TicketScope as _;
use chalk_core::models::ticket::TicketScope::Unrestricted as _;
use chalk_core::models::ticket::TicketSort::Number as _;
use chalk_core::models::ticket::TicketSource::Email as _;
use chalk_core::models::ticket::TicketSource::Portal as _;
use chalk_core::models::ticket::TicketStatus as _;
use chalk_core::models::token_scope as _;
use chalk_core::models::token_scope::TokenScope as _;
use chalk_core::models::user::User as _;
use chalk_core::oneroster_csv::read_oneroster_csv as _;
use chalk_core::oneroster_csv::write_oneroster_csv as _;
use chalk_core::passwords as _;
use chalk_core::passwords::PasswordGenerator as _;
use chalk_core::remote_write as _;
use chalk_core::sync as _;
use chalk_core::sync::sweep_absences as _;
use chalk_core::sync::SweepMode::Apply as _;
use chalk_core::sync::SyncEngine as _;
use chalk_core::sync::PERSIST_ORDER as _;
use chalk_core::ticket_service::NewTicket as _;
use chalk_core::ticket_service::TicketService as _;
use chalk_core::totp as _;
use chalk_core::totp::code_at as _;
use chalk_core::totp::generate_secret as _;
use chalk_core::totp::TOTP_DIGITS as _;
use chalk_core::totp::TOTP_SKEW_STEPS as _;
use chalk_core::totp::TOTP_STEP_SECONDS as _;
use chalk_core::webhooks::changeset::ChangesetBuilder as _;
use chalk_core::webhooks::delivery as _;
use chalk_core::webhooks::delivery::WebhookDeliveryEngine as _;
use chalk_core::webhooks::models as _;
use chalk_core::webhooks::models::EntityType as _;
use chalk_core::webhooks::models::SyncChangeset as _;

/// Associated items: `use` cannot import them, so name them as values.
#[allow(dead_code)]
fn associated_items() {
    let _: fn(std::path::PathBuf) -> _ = chalk_core::attachments::FsAttachmentStore::new;
    let _ = chalk_core::config::ChalkConfig::generate_default;
    let _ = chalk_core::config::SisProvider::ALL;
    let _ = chalk_core::connectors::SyncPayload::default;
    let _ = chalk_core::db::DatabasePool::new_sqlite_memory;
    let _ = chalk_core::db::sealing::SealingConfigRepo::load_key;
    let _ = chalk_core::db::sealing::SealingConfigRepo::new;
    let _ = chalk_core::db::sqlite::SqliteRepository::new;
    let _ = chalk_core::error::Result::<()>::Ok;
    let _: fn(String, String, String) -> _ = chalk_core::mail::EmailMessage::new;
    let _ = chalk_core::mail::SmtpMailer::new;
    let _ = chalk_core::models::access_token::AccessToken::issue;
    let _ = chalk_core::models::api_token::ApiToken::mint;
    let _: fn(String) -> _ = chalk_core::models::asset::Asset::new;
    let _ = chalk_core::models::asset::AssetStatus::parse;
    let _: fn(String, String, _, _) -> _ = chalk_core::models::asset::NewAssetEvent::simple;
    let _ = chalk_core::models::change_set::ChangeSetFilter::default;
    let _ = chalk_core::models::console_user::Actor::from_console_user;
    let _ = chalk_core::models::console_user::Actor::from_roster_admin;
    let _ = chalk_core::models::console_user::Actor::shared_admin;
    let _ = chalk_core::models::page::Page::<()>::new;
    let _ = chalk_core::models::page::PageRequest::from_page_number;
    let _ = chalk_core::models::page::PageRequest::new;
    let _: fn(String, String, String) -> _ = chalk_core::models::saved_view::SavedView::new;
    let _ = chalk_core::models::sync::UserFilter::default;
    let _: fn(String, i64) -> _ = chalk_core::models::sync::UserFilter::search;
    let _ = chalk_core::models::ticket::RequesterMatch::of;
    let _: fn(String, String) -> _ = chalk_core::models::ticket::Ticket::new;
    let _ = chalk_core::models::ticket::TicketFilter::default;
    let _ = chalk_core::models::ticket::TicketPatch::status_change;
    let _ = chalk_core::models::ticket::TicketScope::permits;
    let _ = chalk_core::ticket_service::TicketService::new;
    let _ = chalk_core::webhooks::delivery::WebhookDeliveryEngine::new;
}

/// The facade re-exports, it never copies: a trait implemented through its
/// `chalk_core` path is the chalk-model trait, and a type is the same type.
#[test]
fn reexports_are_the_original_items() {
    use std::any::TypeId;
    assert_eq!(
        TypeId::of::<dyn chalk_core::db::repository::ChalkRepository>(),
        TypeId::of::<dyn chalk_model::repository::ChalkRepository>()
    );
    assert_eq!(
        TypeId::of::<chalk_core::error::ChalkError>(),
        TypeId::of::<chalk_model::error::ChalkError>()
    );
    assert_eq!(
        TypeId::of::<chalk_core::models::user::User>(),
        TypeId::of::<chalk_model::models::user::User>()
    );
    assert_eq!(
        TypeId::of::<chalk_core::webhooks::models::EntityType>(),
        TypeId::of::<chalk_model::webhooks::models::EntityType>()
    );
    assert_eq!(
        TypeId::of::<chalk_core::connectors::SyncPayload>(),
        TypeId::of::<chalk_model::models::sync::SyncPayload>()
    );
    assert_eq!(
        TypeId::of::<chalk_core::db::sqlite::SqliteRepository>(),
        TypeId::of::<chalk_db::db::sqlite::SqliteRepository>()
    );
    assert_eq!(
        TypeId::of::<dyn chalk_core::remote_write::RemoteWriter>(),
        TypeId::of::<dyn chalk_services::remote_write::RemoteWriter>()
    );
}

/// The list above cannot fall behind the code: every `chalk_core::` path
/// any file under crates/ names (the grep in the header, done in Rust) must
/// be imported or referenced here.
#[test]
fn every_path_the_workspace_names_is_listed() {
    let listed = include_str!("public_paths.rs").replace("::<()>", "");
    let this_file = std::path::Path::new(file!()).file_name().unwrap();
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")];
    let mut missing = std::collections::BTreeSet::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            if path.file_name() == Some(this_file) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue; // not text
            };
            for (at, _) in text.match_indices("chalk_core::") {
                let rest = &text[at..];
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                    .unwrap_or(rest.len());
                let named = rest[..end].trim_end_matches(':');
                if named != "chalk_core"
                    && !listed.contains(&format!("{named} as _;"))
                    && !listed.contains(&format!("= {named};"))
                {
                    missing.insert(format!("{named} ({})", path.display()));
                }
            }
        }
    }
    assert!(
        missing.is_empty(),
        "chalk_core:: paths named in the workspace but not listed in public_paths.rs:\n{}",
        missing.into_iter().collect::<Vec<_>>().join("\n")
    );
}
