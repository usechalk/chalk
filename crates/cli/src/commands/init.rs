use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use chalk_core::config::{
    ChalkConfig, ChalkSection, DatabaseConfig, DatabaseDriver, IdpConfig, SisConfig, SisProvider,
};
use chalk_core::crypto;
use chalk_core::db::sealing::SealingConfigRepo;
use chalk_core::db::DatabasePool;
use chalk_idp::certs::generate_saml_keypair;
use tracing::info;

use super::common;

/// Re-export of `chalk_core::config::default_data_dir` so the CLI's `main`
/// dispatcher can keep referring to `commands::init::default_data_dir`.
pub use chalk_core::config::default_data_dir;

/// The master key's file name, inside `[chalk] data_dir`.
const MASTER_KEY_FILE: &str = "chalk.key";

/// Where `serve` (and init) find the master key for this config.
pub fn master_key_path(config: &ChalkConfig) -> PathBuf {
    Path::new(&config.chalk.data_dir).join(MASTER_KEY_FILE)
}

/// Characters in the generated admin password.
const ADMIN_PASSWORD_LENGTH: usize = 20;
/// 32 symbols, so a random byte maps onto one without bias: lowercase
/// letters and digits minus the look-alikes `l`, `o`, `0` and `1`.
const PASSWORD_ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
const _: () = assert!(ADMIN_PASSWORD_LENGTH <= 32, "one random byte per character");

/// Every file `init` creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitFile {
    Config,
    MasterKey,
    SamlKey,
    SamlCert,
    Database,
}

impl InitFile {
    #[cfg(test)]
    const ALL: [InitFile; 5] = [
        Self::Config,
        Self::MasterKey,
        Self::SamlKey,
        Self::SamlCert,
        Self::Database,
    ];

    #[cfg(test)]
    fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::MasterKey => "master_key",
            Self::SamlKey => "saml_key",
            Self::SamlCert => "saml_cert",
            Self::Database => "database",
        }
    }

    /// The Unix mode the file is created with. The certificate is public;
    /// everything else holds a secret, a password hash or the roster.
    fn mode(self) -> u32 {
        match self {
            Self::SamlCert => 0o644,
            Self::Config | Self::MasterKey | Self::SamlKey | Self::Database => 0o600,
        }
    }
}

/// How long a run that finds a SAML key without its cert waits for the
/// concurrent run that wrote the key to write the cert.
const CERT_WAIT_POLLS: u32 = 20;
const CERT_WAIT_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Whether a file was made by this run or was already there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Created,
    Kept,
}

impl Outcome {
    fn describe(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Kept => "kept",
        }
    }
}

/// Create `path` holding `contents`, unless something is already there.
///
/// Nothing `init` makes is ever written over: the master key seals every
/// stored credential, the SAML key is what partners trust, and chalk.toml is
/// the operator's. Re-running `init` used to replace all three — and a new
/// master key leaves every sealed secret unreadable.
///
/// The bytes go to a temporary file beside `path`, are synced, and are then
/// linked into place with a no-clobber rename. So a crash leaves the path
/// absent or whole (never truncated), and of two concurrent runs exactly one
/// creates it.
fn create_file_once(path: &Path, contents: &[u8], file: InitFile) -> anyhow::Result<Outcome> {
    let tmp = staged(path, contents, file)?;
    match tmp.persist_noclobber(path) {
        Ok(_) => {
            common::sync_parent_dir(path);
            Ok(Outcome::Created)
        }
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(Outcome::Kept),
        Err(e) => Err(e.error).with_context(|| format!("could not create {}", path.display())),
    }
}

/// Write `contents` to a synced temporary file in `path`'s directory, with
/// `file`'s mode, ready to be linked into place.
fn staged(path: &Path, contents: &[u8], file: InitFile) -> anyhow::Result<tempfile::NamedTempFile> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("could not create a temporary file in {}", dir.display()))?;
    tmp.write_all(contents)
        .with_context(|| format!("could not write {}", path.display()))?;
    set_mode(tmp.path(), file.mode())?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("could not sync {}", path.display()))?;
    Ok(tmp)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("could not set the mode of {}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> anyhow::Result<()> {
    Ok(())
}

/// A fresh admin password, shown once by `init` and stored only as a hash.
/// It used to be "chalk-admin" on every install.
fn generate_admin_password() -> String {
    crypto::generate_key()
        .iter()
        .take(ADMIN_PASSWORD_LENGTH)
        .map(|b| char::from(PASSWORD_ALPHABET[usize::from(*b) % PASSWORD_ALPHABET.len()]))
        .collect()
}

fn parse_provider(provider: &str) -> anyhow::Result<SisProvider> {
    match provider {
        "powerschool" => Ok(SisProvider::PowerSchool),
        "infinite_campus" => Ok(SisProvider::InfiniteCampus),
        "skyward" => Ok(SisProvider::Skyward),
        "oneroster_csv" => Ok(SisProvider::OneRosterCsv),
        other => anyhow::bail!(
            "Unknown SIS provider: {other}. \
             Supported: powerschool, infinite_campus, skyward, oneroster_csv"
        ),
    }
}

/// The config a fresh install gets: SQLite and the SAML keypair under
/// `data_dir`, and `admin_password`'s hash.
fn fresh_config(
    data_dir: &str,
    sis_provider: SisProvider,
    admin_password: &str,
) -> anyhow::Result<ChalkConfig> {
    let data_path = Path::new(data_dir);
    let path_in = |name: &str| data_path.join(name).to_string_lossy().to_string();

    // IC and Skyward need a token_url placeholder since it's not derivable
    // from base_url. PowerSchool derives it; the CSV provider doesn't use it.
    let token_url = match sis_provider {
        SisProvider::InfiniteCampus | SisProvider::Skyward => {
            Some("https://your-sis-instance.example.com/oauth/token".into())
        }
        SisProvider::PowerSchool | SisProvider::OneRosterCsv => None,
    };

    let admin_password_hash = chalk_console::auth::hash_password(admin_password)
        .map_err(|e| anyhow::anyhow!("failed to hash admin password: {e}"))?;

    Ok(ChalkConfig {
        chalk: ChalkSection {
            instance_name: "My School District".into(),
            data_dir: data_dir.to_string(),
            public_url: None,
            database: DatabaseConfig {
                driver: DatabaseDriver::Sqlite,
                path: Some(path_in("chalk.db")),
                url: None,
                schema: None,
            },
            telemetry: Default::default(),
            admin_password_hash: Some(admin_password_hash),
            alerts_email: None,
            daily_digest: false,
        },
        modules: Default::default(),
        sis: SisConfig {
            provider: Some(sis_provider),
            token_url,
            ..Default::default()
        },
        idp: IdpConfig {
            saml_cert_path: Some(path_in("saml_cert.pem")),
            saml_key_path: Some(path_in("saml_key.pem")),
            ..Default::default()
        },
        google_sync: Default::default(),
        device_sync: Default::default(),
        agent: Default::default(),
        marketplace: Default::default(),
        helpdesk: Default::default(),
        oneroster_api: Default::default(),
        mail: None,
        sso_partners: Vec::new(),
        webhooks: Vec::new(),
        ad_sync: Default::default(),
        mdm: Default::default(),
        entra: Default::default(),
    })
}

/// The master key: created if absent. One that is there is kept, but only
/// if `serve` could use it — a key of the wrong length (torn by an older
/// init) is refused rather than kept or replaced, because it may be the
/// only copy of the real key's bytes.
fn ensure_master_key(path: &Path) -> anyhow::Result<Outcome> {
    let outcome = create_file_once(path, &crypto::generate_key(), InitFile::MasterKey)?;
    if outcome == Outcome::Kept {
        SealingConfigRepo::load_key(path).map_err(|e| {
            anyhow::anyhow!(
                "{e}. init will not replace it: every stored credential is sealed with \
                 the master key. Restore {} from a backup.",
                path.display()
            )
        })?;
    }
    Ok(outcome)
}

/// The SAML keypair. The private key is the commit point: a pair is
/// generated only when there is no key, and only the run whose key landed
/// writes the certificate (so of two concurrent runs, the cert on disk is
/// always the key's own). A key without its cert is refused: init cannot
/// rebuild the certificate and will not replace a key partners may trust.
fn ensure_saml_keypair(cert: &Path, key: &Path) -> anyhow::Result<Outcome> {
    if key.exists() {
        // A concurrent init that has just committed its key writes the cert
        // next: give it a moment before calling the key stranded.
        for _ in 0..CERT_WAIT_POLLS {
            if cert.exists() {
                return Ok(Outcome::Kept);
            }
            std::thread::sleep(CERT_WAIT_POLL);
        }
        anyhow::bail!(
            "{key} exists but {cert} does not. init cannot rebuild a certificate for an \
             existing private key, and will not replace the key. If nothing uses this \
             keypair yet (an earlier init stopped part-way), delete {key} and run init \
             again; otherwise restore {cert} from a backup.",
            key = key.display(),
            cert = cert.display()
        );
    }
    let (cert_pem, key_pem) = generate_saml_keypair("Chalk IDP")?;
    match create_file_once(key, key_pem.as_bytes(), InitFile::SamlKey)? {
        // Ours is the key on disk, so any certificate there belongs to a
        // key that is gone: replace it with ours.
        Outcome::Created => {
            staged(cert, cert_pem.as_bytes(), InitFile::SamlCert)?
                .persist(cert)
                .with_context(|| format!("could not create {}", cert.display()))?;
            common::sync_parent_dir(cert);
            Ok(Outcome::Created)
        }
        // Another init committed its key first and writes its own cert.
        Outcome::Kept => Ok(Outcome::Kept),
    }
}

/// What one `init` run did.
#[derive(Debug)]
struct InitReport {
    config_path: PathBuf,
    config: Outcome,
    master_key: (PathBuf, Outcome),
    saml: Option<(PathBuf, PathBuf, Outcome)>,
    database: Option<PathBuf>,
    /// Set only when this run's chalk.toml is the one on disk: a password
    /// whose hash is not stored must never be printed.
    admin_password: Option<String>,
}

/// Bring `data_dir` up to a complete install without replacing anything.
///
/// On a fresh directory that is everything; on an existing one it is only
/// what is missing, at the paths the existing chalk.toml names. A run that
/// stopped part-way can always be re-run.
async fn initialise(data_dir: &str, provider: &str) -> anyhow::Result<InitReport> {
    let sis_provider = parse_provider(provider)?;
    let data_path = Path::new(data_dir);
    if !data_path.exists() {
        std::fs::create_dir_all(data_path)
            .with_context(|| format!("could not create {data_dir}"))?;
        info!("Created data directory: {}", data_dir);
    }

    let config_path = data_path.join("chalk.toml");
    let (config, fresh) = if config_path.exists() {
        let existing = ChalkConfig::load(&config_path).with_context(|| {
            format!(
                "{} exists but could not be read; init leaves it untouched",
                config_path.display()
            )
        })?;
        if existing.sis.provider.as_ref() != Some(&sis_provider) {
            info!("Keeping the SIS provider chalk.toml already names; --provider is not applied");
        }
        (existing, None)
    } else {
        let password = generate_admin_password();
        (
            fresh_config(data_dir, sis_provider, &password)?,
            Some(password),
        )
    };

    let key_path = master_key_path(&config);
    let key = ensure_master_key(&key_path)?;

    let saml = match (&config.idp.saml_cert_path, &config.idp.saml_key_path) {
        (Some(cert), Some(key)) => {
            let (cert, key) = (PathBuf::from(cert), PathBuf::from(key));
            let outcome = ensure_saml_keypair(&cert, &key)?;
            Some((cert, key, outcome))
        }
        _ => None,
    };

    let (config_outcome, admin_password) = match fresh {
        Some(password) => {
            let toml_str = toml::to_string_pretty(&config)?;
            match create_file_once(&config_path, toml_str.as_bytes(), InitFile::Config)? {
                Outcome::Created => (Outcome::Created, Some(password)),
                // Another init wrote chalk.toml first; ours, and the
                // password whose hash it held, are discarded.
                Outcome::Kept => (Outcome::Kept, None),
            }
        }
        None => (Outcome::Kept, None),
    };

    let database = match config.chalk.database.driver {
        DatabaseDriver::Sqlite => {
            let path = config
                .chalk
                .database
                .path
                .clone()
                .ok_or_else(|| anyhow::anyhow!("SQLite path not configured"))?;
            // Created empty first so the roster gets an owner-only file;
            // SQLite gives its journal files the database's mode.
            create_file_once(Path::new(&path), b"", InitFile::Database)?;
            DatabasePool::new_sqlite(&format!("sqlite:{path}?mode=rwc")).await?;
            info!("Database initialized at {}", path);
            Some(PathBuf::from(path))
        }
        // `chalk serve` creates and migrates the Postgres schema.
        DatabaseDriver::Postgres => None,
    };

    Ok(InitReport {
        config_path,
        config: config_outcome,
        master_key: (key_path, key),
        saml,
        database,
        admin_password,
    })
}

/// Run the `init` command: create whatever of the data directory, master
/// key, SAML keypair, configuration and database is missing.
pub async fn run(data_dir: &str, provider: &str) -> anyhow::Result<()> {
    let report = initialise(data_dir, provider).await?;

    println!("Chalk initialized successfully!");
    println!("  Data directory: {}", data_dir);
    println!(
        "  Configuration: {} ({})",
        report.config_path.display(),
        report.config.describe()
    );
    match &report.database {
        Some(path) => println!("  Database:      {}", path.display()),
        None => println!("  Database:      PostgreSQL (migrated by `chalk serve`)"),
    }
    if let Some((cert, key, outcome)) = &report.saml {
        println!(
            "  SAML cert:     {} ({})",
            cert.display(),
            outcome.describe()
        );
        println!(
            "  SAML key:      {} ({})",
            key.display(),
            outcome.describe()
        );
    }
    println!(
        "  Master key:    {} ({})",
        report.master_key.0.display(),
        report.master_key.1.describe()
    );
    match &report.admin_password {
        Some(password) => {
            println!("  Admin password: {password}");
            println!("    Shown once: only its hash is stored. Note it now.");
        }
        None => println!("  Admin password: unchanged (chalk.toml was already there)"),
    }
    println!();
    println!("Next steps:");
    println!(
        "  1. Edit {} to configure your SIS connection",
        report.config_path.display()
    );
    println!("  2. Run `chalk sync --dry-run` to test your connection");
    println!("  3. Run `chalk sync` to perform the first sync");
    println!("  4. Enable IDP in config and configure SAML for Google Workspace");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_str(dir: &tempfile::TempDir) -> String {
        dir.path().to_string_lossy().to_string()
    }

    #[tokio::test]
    async fn init_creates_files_in_temp_dir() {
        let temp = tempfile::tempdir().unwrap();
        let temp_dir = temp.path();
        let data_dir = dir_str(&temp);
        run(&data_dir, "powerschool").await.unwrap();

        // Verify config file was created and is valid TOML
        let config_path = temp_dir.join("chalk.toml");
        assert!(config_path.exists());
        let content = std::fs::read_to_string(&config_path).unwrap();
        let config: ChalkConfig = toml::from_str(&content).unwrap();
        assert_eq!(config.chalk.instance_name, "My School District");
        assert_eq!(config.chalk.data_dir, data_dir);
        assert_eq!(config.sis.provider, Some(SisProvider::PowerSchool));

        // Verify database file was created
        assert!(temp_dir.join("chalk.db").exists());

        // Verify SAML cert and key were generated
        let saml_cert_path = temp_dir.join("saml_cert.pem");
        let saml_key_path = temp_dir.join("saml_key.pem");
        let cert_content = std::fs::read_to_string(&saml_cert_path).unwrap();
        assert!(cert_content.starts_with("-----BEGIN CERTIFICATE-----"));
        let key_content = std::fs::read_to_string(&saml_key_path).unwrap();
        assert!(key_content.starts_with("-----BEGIN PRIVATE KEY-----"));

        // Verify config references the cert paths
        assert_eq!(
            config.idp.saml_cert_path.as_deref(),
            Some(saml_cert_path.to_string_lossy().as_ref())
        );
        assert_eq!(
            config.idp.saml_key_path.as_deref(),
            Some(saml_key_path.to_string_lossy().as_ref())
        );

        // Verify master key was generated where serve looks for it
        let key_bytes = std::fs::read(master_key_path(&config)).unwrap();
        assert_eq!(key_bytes.len(), 32);
        assert!(config.chalk.admin_password_hash.is_some());
    }

    #[tokio::test]
    async fn init_rejects_unknown_provider() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("never-created");
        let result = run(&data_dir.to_string_lossy(), "unknown_provider").await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Unknown SIS provider"));
        // Inputs are checked before anything touches the disk.
        assert!(
            !data_dir.exists(),
            "a rejected init must not leave a directory"
        );
    }

    #[test]
    fn init_accepts_all_valid_providers() {
        for provider in SisProvider::ALL {
            assert_eq!(parse_provider(provider.wire_name()).unwrap(), provider);
        }
    }

    /// Re-running init used to overwrite chalk.key, the SAML keypair and
    /// chalk.toml: every sealed credential became unreadable, every SAML
    /// partner stopped trusting the IdP, and the operator's config was gone.
    #[tokio::test]
    async fn rerunning_init_keeps_every_secret_and_the_config() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = dir_str(&temp);
        let first = initialise(&data_dir, "powerschool").await.unwrap();
        assert!(first.admin_password.is_some());

        let config_path = temp.path().join("chalk.toml");
        let edited = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("My School District", "Springfield USD");
        std::fs::write(&config_path, &edited).unwrap();
        let names = ["chalk.key", "saml_key.pem", "saml_cert.pem", "chalk.toml"];
        let before: Vec<Vec<u8>> = names
            .iter()
            .map(|n| std::fs::read(temp.path().join(n)).unwrap())
            .collect();

        let second = initialise(&data_dir, "skyward").await.unwrap();
        let after: Vec<Vec<u8>> = names
            .iter()
            .map(|n| std::fs::read(temp.path().join(n)).unwrap())
            .collect();
        assert_eq!(before, after, "a re-run must not change {names:?}");
        assert_eq!(second.config, Outcome::Kept);
        assert_eq!(second.master_key.1, Outcome::Kept);
        assert!(matches!(second.saml, Some((_, _, Outcome::Kept))));
        assert!(
            second.admin_password.is_none(),
            "a re-run prints no password: the stored hash is not its"
        );
    }

    /// The password init prints is the one chalk.toml holds the hash of.
    /// It used to be "chalk-admin" on every install in the world.
    #[tokio::test]
    async fn the_printed_admin_password_signs_in_and_is_not_shared() {
        let temp = tempfile::tempdir().unwrap();
        // The SAML pair is not under test here: skip its key generation.
        let report = {
            std::fs::write(temp.path().join("saml_key.pem"), b"k").unwrap();
            std::fs::write(temp.path().join("saml_cert.pem"), b"c").unwrap();
            initialise(&dir_str(&temp), "powerschool").await.unwrap()
        };
        let password = report.admin_password.expect("a fresh install prints one");
        let config = ChalkConfig::load(&temp.path().join("chalk.toml")).unwrap();
        let hash = config.chalk.admin_password_hash.unwrap();
        assert!(chalk_core::auth::verify_password(&hash, &password).unwrap());
        assert!(!chalk_core::auth::verify_password(&hash, "chalk-admin").unwrap());
        assert_eq!(password.len(), ADMIN_PASSWORD_LENGTH);
        assert!(password.bytes().all(|b| PASSWORD_ALPHABET.contains(&b)));
        assert_ne!(generate_admin_password(), generate_admin_password());
    }

    /// A master key of the wrong length is refused, not replaced: it may be
    /// all that is left of the key every credential is sealed with.
    #[tokio::test]
    async fn a_damaged_master_key_is_refused_not_replaced() {
        let temp = tempfile::tempdir().unwrap();
        let key = temp.path().join("chalk.key");
        std::fs::write(&key, b"torn").unwrap();
        let err = initialise(&dir_str(&temp), "powerschool")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("will not replace"), "{err}");
        assert_eq!(std::fs::read(&key).unwrap(), b"torn");
        assert!(!temp.path().join("chalk.toml").exists());
    }

    #[tokio::test]
    async fn a_saml_key_without_its_cert_is_refused_not_replaced() {
        let temp = tempfile::tempdir().unwrap();
        let key = temp.path().join("saml_key.pem");
        std::fs::write(&key, b"the key partners trust").unwrap();
        let err = initialise(&dir_str(&temp), "powerschool")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("will not replace the key"),
            "{err}"
        );
        assert_eq!(std::fs::read(&key).unwrap(), b"the key partners trust");
    }

    #[test]
    fn create_file_once_never_overwrites() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("secret");
        assert_eq!(
            create_file_once(&path, b"first", InitFile::MasterKey).unwrap(),
            Outcome::Created
        );
        assert_eq!(
            create_file_once(&path, b"second", InitFile::MasterKey).unwrap(),
            Outcome::Kept
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        // No temporary file is left beside it.
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    /// Two inits on one fresh volume: everything is created once, the cert
    /// is the key's own, and only the run whose chalk.toml landed prints a
    /// password — the one that works.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_inits_agree_on_one_install() {
        let temp = tempfile::tempdir().unwrap();
        let spawn = |data_dir: String| {
            tokio::spawn(async move { initialise(&data_dir, "powerschool").await })
        };
        let (a, b) = (spawn(dir_str(&temp)), spawn(dir_str(&temp)));
        let (a, b) = (a.await.unwrap().unwrap(), b.await.unwrap().unwrap());
        let printed: Vec<String> = [a.admin_password, b.admin_password]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(printed.len(), 1, "exactly one run prints a password");
        let config = ChalkConfig::load(&temp.path().join("chalk.toml")).unwrap();
        let hash = config.chalk.admin_password_hash.unwrap();
        assert!(chalk_core::auth::verify_password(&hash, &printed[0]).unwrap());
        let key_pem = std::fs::read(temp.path().join("saml_key.pem")).unwrap();
        let cert_pem = std::fs::read_to_string(temp.path().join("saml_cert.pem")).unwrap();
        assert!(
            chalk_idp::certs::jwk_from_pem(&key_pem).is_ok(),
            "the key on disk is a whole key"
        );
        assert!(cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(
            [a.saml, b.saml]
                .iter()
                .filter(|s| matches!(s, Some((_, _, Outcome::Created))))
                .count()
                == 1,
            "exactly one run writes the keypair"
        );
    }

    /// Source of the code under test, without its tests.
    fn shipped_source() -> &'static str {
        let src = include_str!("init.rs");
        &src[..src.find("#[cfg(test)]\nmod tests").unwrap()]
    }

    #[test]
    fn conforms_to_tla_first_run_init() {
        let spec = chalk_formal::Spec::load("FirstRunInit");
        spec.assert_mapping(
            "FileModes",
            InitFile::ALL,
            |f| f.name(),
            |f| i64::from(f.mode()),
        );

        // CreateOnly: an existing file is kept, byte for byte.
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("f");
        std::fs::write(&path, b"existing").unwrap();
        let kept = create_file_once(&path, b"new", InitFile::Config).unwrap() == Outcome::Kept
            && std::fs::read(&path).unwrap() == b"existing";
        spec.assert_value("CreateOnly", kept);

        // AtomicCreate: every file goes through the staged, synced,
        // no-clobber path; nothing writes a final path in place.
        let src = shipped_source();
        let atomic = src.contains(".persist_noclobber(path)")
            && src.contains(".sync_all()")
            && !src.contains("std::fs::write(")
            && !src.contains("File::create(");
        spec.assert_value("AtomicCreate", atomic);

        spec.assert_int(
            "AdminPasswordLength",
            i64::try_from(ADMIN_PASSWORD_LENGTH).unwrap(),
        );

        use chalk_core::config::DatabaseDriver;
        spec.assert_predicate(
            "CliDrivers",
            [DatabaseDriver::Sqlite, DatabaseDriver::Postgres],
            |d| match d {
                DatabaseDriver::Sqlite => "sqlite",
                DatabaseDriver::Postgres => "postgres",
            },
            |d| common::assert_sqlite_only(d).is_ok(),
        );

        // The label each connector records runs under: the sync side.
        let recorded = |p: &SisProvider| match p {
            SisProvider::PowerSchool => chalk_core::connectors::powerschool::PROVIDER_NAME,
            SisProvider::InfiniteCampus => chalk_core::connectors::infinite_campus::PROVIDER_NAME,
            SisProvider::Skyward => chalk_core::connectors::skyward::PROVIDER_NAME,
            SisProvider::OneRosterCsv => chalk_core::connectors::oneroster_csv::PROVIDER_NAME,
        };
        spec.assert_mapping(
            "SyncRunLabel",
            SisProvider::ALL,
            |p| p.wire_name(),
            recorded,
        );

        // The label status looks up: the read side, SIS on and off.
        let mut config = ChalkConfig::generate_default();
        for sis_on in [true, false] {
            config.sis.enabled = sis_on;
            config.sis.provider = None;
            spec.assert_value(
                "UnsetProviderLabel",
                crate::commands::status::sync_run_provider_label(&config),
            );
        }
        let ignores_switch = SisProvider::ALL.iter().all(|p| {
            config.sis.provider = Some(p.clone());
            [true, false].iter().all(|on| {
                config.sis.enabled = *on;
                crate::commands::status::sync_run_provider_label(&config) == recorded(p)
            })
        });
        spec.assert_value("StatusLabelIgnoresSisSwitch", ignores_switch);
    }

    /// Every created file gets the mode the spec gives it (Unix only).
    #[cfg(unix)]
    #[test]
    fn created_files_get_their_modes() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        for file in InitFile::ALL {
            let path = temp.path().join(file.name());
            create_file_once(&path, b"x", file).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, file.mode(), "{}", file.name());
        }
    }
}
