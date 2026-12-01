use std::path::Path;

use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{DemographicsRepository, PasswordRepository, UserRepository};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::sync::UserFilter;
use chalk_core::models::user::User;
use chalk_core::passwords::{needs_default_password, ExistingPassword, PasswordGenerator};
use chalk_idp::auth::hash_password;
use tracing::info;

use super::common;

/// Run the `passwords admin-hash` command.
///
/// Reads a password from stdin and prints the `chalk.toml` line that sets it.
///
/// This exists because `chalk init` was the only thing that ever wrote
/// `admin_password_hash`, so an operator whose console had no password — the
/// state `serve` now refuses to start in — had no supported way out of it. A
/// startup error naming a fix that does not exist is not a guard, it is a wall.
///
/// It prints rather than edits. Rewriting `chalk.toml` in place would mean
/// re-serialising it, and that discards the comments and ordering an operator
/// put there; a line to paste costs them two seconds and cannot corrupt
/// anything.
///
/// Stdin rather than a prompt or an argument: an argument lands in shell
/// history and in `ps`, and a no-echo prompt would mean a new dependency for
/// one command. `printf '%s' 'secret' | chalk passwords admin-hash` leaks
/// neither.
pub fn run_admin_hash() -> anyhow::Result<()> {
    use std::io::Read;

    let mut password = String::new();
    std::io::stdin().read_to_string(&mut password)?;
    // A trailing newline is an artifact of how the password was piped in, not
    // part of it. Anything else is left alone — spaces in a password are the
    // user's business.
    let password = password.strip_suffix('\n').unwrap_or(&password);
    let password = password.strip_suffix('\r').unwrap_or(password);

    if password.is_empty() {
        anyhow::bail!(
            "no password on stdin. Try: printf '%s' 'your-password' | chalk passwords admin-hash"
        );
    }

    let hash = hash_password(password).map_err(|e| anyhow::anyhow!("could not hash: {e}"))?;
    println!("# Add this under [chalk] in your chalk.toml:");
    println!("admin_password_hash = \"{hash}\"");
    Ok(())
}

/// Run the `passwords generate` command.
pub async fn run(config_path: &str, user_id: Option<&str>, force: bool) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;

    let pattern = config
        .idp
        .default_password_pattern
        .as_deref()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "idp.default_password_pattern is not set in the configuration. \
                 Add it to [idp] in your chalk.toml."
            )
        })?;

    if config.idp.default_password_roles.is_empty() {
        anyhow::bail!(
            "idp.default_password_roles is empty. \
             Add roles (e.g., [\"student\", \"teacher\"]) to [idp] in your chalk.toml."
        );
    }

    info!("Loaded configuration from {}", config_path);
    println!("Password pattern: {pattern}");
    println!(
        "Target roles: {}",
        config.idp.default_password_roles.join(", ")
    );

    common::assert_sqlite_only(&config.chalk.database.driver)?;

    let path = config
        .chalk
        .database
        .path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SQLite path not configured"))?;
    let connect_str = format!("sqlite:{}?mode=rwc", path);
    let pool = DatabasePool::new_sqlite(&connect_str).await?;

    let repo = SqliteRepository::new(common::unwrap_sqlite_pool(pool)?);

    let generator = PasswordGenerator::new(pattern, &config.idp.default_password_roles);

    let users = if let Some(sid) = user_id {
        let user = repo
            .get_user(sid)
            .await?
            .ok_or_else(|| anyhow::anyhow!("user not found: {sid}"))?;
        vec![user]
    } else {
        repo.list_users(&UserFilter::default()).await?
    };

    if let Some(user) = users.first().filter(|_| user_id.is_some()) {
        if !generator.matches_role(user) {
            println!(
                "User {} has role {:?}, which is not in idp.default_password_roles; nothing to do.",
                user.sourced_id, user.role
            );
        }
    }

    let GenerationCounts {
        generated,
        skipped,
        errors,
    } = generate_default_passwords(&repo, &generator, &users, force).await?;

    println!("\nPassword generation complete:");
    println!("  Generated: {generated}");
    println!("  Skipped (existing): {skipped}");
    if errors > 0 {
        println!("  Errors (missing data): {errors}");
    }

    Ok(())
}

/// What one `passwords generate` pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GenerationCounts {
    pub generated: u64,
    /// Users who already had a password (or chose one while this ran).
    pub skipped: u64,
    /// Users whose pattern needed data they do not have.
    pub errors: u64,
}

/// Give every matching user a default password, never overwriting one they
/// have unless `force`. The write is the conditional
/// `set_password_hash_if_absent`, not a plain set after a read: a user who
/// chose a password between this command reading "none" and writing (the
/// hash alone takes a noticeable moment) used to have it overwritten
/// (formal/tla/DefaultPasswordDistribution.tla).
pub async fn generate_default_passwords<R>(
    repo: &R,
    generator: &PasswordGenerator<'_>,
    users: &[User],
    force: bool,
) -> anyhow::Result<GenerationCounts>
where
    R: PasswordRepository + DemographicsRepository + ?Sized,
{
    let mut counts = GenerationCounts::default();
    for user in users {
        if !generator.matches_role(user) {
            continue;
        }

        let existing = repo.get_password_hash(&user.sourced_id).await?;
        if !needs_default_password(ExistingPassword::of(existing.as_deref()), force) {
            counts.skipped += 1;
            continue;
        }

        let demographics = repo.get_demographics(&user.sourced_id).await?;
        match generator.generate_for_user(user, demographics.as_ref()) {
            Ok(password) => {
                let hashed = hash_password(&password)?;
                let written = if force {
                    repo.set_password_hash(&user.sourced_id, &hashed).await?;
                    true
                } else {
                    repo.set_password_hash_if_absent(&user.sourced_id, &hashed)
                        .await?
                };
                if written {
                    counts.generated += 1;
                } else {
                    counts.skipped += 1;
                }
            }
            Err(e) => {
                eprintln!(
                    "Warning: skipping user {} ({}): {e}",
                    user.sourced_id, user.username
                );
                counts.errors += 1;
            }
        }
    }
    Ok(counts)
}

#[cfg(test)]
mod generate_tests {
    use super::*;
    use chalk_core::models::common::{RoleType, Status};
    use chrono::{TimeZone, Utc};

    async fn repo() -> SqliteRepository {
        match DatabasePool::new_sqlite_memory().await.unwrap() {
            DatabasePool::Sqlite(p) => SqliteRepository::new(p),
            DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
        }
    }

    fn user(id: &str, role: RoleType) -> User {
        User {
            sourced_id: id.into(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            metadata: None,
            username: id.into(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "Ann".into(),
            family_name: "Lee".into(),
            middle_name: None,
            role,
            identifier: Some(format!("ID-{id}")),
            email: None,
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec![],
            grades: vec![],
        }
    }

    #[tokio::test]
    async fn only_matching_users_without_a_password_get_one() {
        let repo = repo().await;
        let users = vec![
            user("fresh", RoleType::Student),
            user("has-one", RoleType::Student),
            user("teacher", RoleType::Teacher),
            user("no-email", RoleType::Student),
        ];
        for u in &users {
            repo.upsert_user(u).await.unwrap();
        }
        repo.set_password_hash("has-one", "$chosen").await.unwrap();
        let roles = vec!["student".to_string()];
        let generator = PasswordGenerator::new("{firstName}{identifier}", &roles);
        let counts = generate_default_passwords(&repo, &generator, &users[..3], false)
            .await
            .unwrap();
        assert_eq!(
            counts,
            GenerationCounts {
                generated: 1,
                skipped: 1,
                errors: 0
            }
        );
        let fresh = repo.get_password_hash("fresh").await.unwrap().unwrap();
        assert!(chalk_core::auth::verify_password(&fresh, "AnnID-fresh").unwrap());
        assert_eq!(
            repo.get_password_hash("has-one").await.unwrap().as_deref(),
            Some("$chosen")
        );
        assert_eq!(repo.get_password_hash("teacher").await.unwrap(), None);

        let generator = PasswordGenerator::new("{email}", &roles);
        let counts = generate_default_passwords(&repo, &generator, &users[3..], false)
            .await
            .unwrap();
        assert_eq!(counts.errors, 1);
    }

    #[tokio::test]
    async fn force_overwrites_and_nothing_else_does() {
        let repo = repo().await;
        let u = user("u1", RoleType::Student);
        repo.upsert_user(&u).await.unwrap();
        repo.set_password_hash("u1", "$chosen").await.unwrap();
        let roles = vec!["student".to_string()];
        let generator = PasswordGenerator::new("{firstName}{identifier}", &roles);
        let counts = generate_default_passwords(&repo, &generator, std::slice::from_ref(&u), true)
            .await
            .unwrap();
        assert_eq!(counts.generated, 1);
        let hash = repo.get_password_hash("u1").await.unwrap().unwrap();
        assert!(chalk_core::auth::verify_password(&hash, "AnnID-u1").unwrap());
    }

    /// Regression: the generator read "no password", then wrote one with an
    /// unconditional set, so a password the user chose in between was lost.
    /// The conditional write refuses once a password exists.
    #[tokio::test]
    async fn a_password_chosen_mid_run_is_not_overwritten() {
        let repo = repo().await;
        repo.upsert_user(&user("u1", RoleType::Student))
            .await
            .unwrap();
        repo.set_password_hash("u1", "").await.unwrap();
        // The generator decided (empty means "needs one") ...
        assert!(needs_default_password(
            ExistingPassword::of(repo.get_password_hash("u1").await.unwrap().as_deref()),
            false
        ));
        // ... the user sets their own ...
        repo.set_password_hash("u1", "$chosen").await.unwrap();
        // ... and the generator's write is refused.
        assert!(!repo
            .set_password_hash_if_absent("u1", "$generated")
            .await
            .unwrap());
        assert_eq!(
            repo.get_password_hash("u1").await.unwrap().as_deref(),
            Some("$chosen")
        );
        repo.set_password_hash("u1", "").await.unwrap();
        assert!(repo
            .set_password_hash_if_absent("u1", "$generated")
            .await
            .unwrap());
    }
}

#[cfg(test)]
mod admin_hash_tests {
    /// The whole point of `admin-hash` is that the console accepts what it
    /// prints. This crate hashes with `chalk_idp::auth` and the console
    /// verifies with `chalk_console::auth`; both delegate to
    /// `chalk_core::auth` today, so they agree — but that is an implementation
    /// detail of two crates that could drift apart without either one looking
    /// wrong on its own. If they ever do, the symptom is an operator locked out
    /// of their own console by the command that was supposed to let them in.
    #[test]
    fn the_hash_it_prints_is_one_the_console_will_accept() {
        let hash = super::hash_password("correct horse battery staple").unwrap();
        assert!(
            chalk_core::auth::verify_password(&hash, "correct horse battery staple").unwrap(),
            "the console could not verify a hash this command produced"
        );
        assert!(
            !chalk_core::auth::verify_password(&hash, "wrong password").unwrap(),
            "verification accepted the wrong password"
        );
    }
}
