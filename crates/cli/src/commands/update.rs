use anyhow::{bail, Context};
use futures_util::StreamExt;
use serde::Deserialize;
use std::cmp::Ordering;
use std::io::Write;
use std::path::Path;
use tracing::{info, warn};

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const GITHUB_API_URL: &str = "https://api.github.com/repos/usechalk/chalk/releases/latest";

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

/// Return the expected binary asset name for the current platform.
fn asset_name() -> anyhow::Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("chalk-x86_64-unknown-linux-gnu"),
        ("macos", "x86_64") => Ok("chalk-x86_64-apple-darwin"),
        ("macos", "aarch64") => Ok("chalk-aarch64-apple-darwin"),
        ("windows", "x86_64") => Ok("chalk-x86_64-pc-windows-msvc.exe"),
        (os, arch) => bail!("Unsupported platform: {os}/{arch}"),
    }
}

/// A version split into its numeric release part and optional pre-release
/// tag (`1.10.0-rc1` is `[1, 10, 0]` and `rc1`).
fn parse_version(s: &str) -> Option<(Vec<u64>, Option<&str>)> {
    let s = s.trim().trim_start_matches('v');
    let (release, pre) = match s.split_once('-') {
        Some((r, p)) if !p.is_empty() => (r, Some(p)),
        Some(_) => return None,
        None => (s, None),
    };
    let parts = release
        .split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    (!parts.is_empty()).then_some((parts, pre))
}

/// Order two versions numerically (`1.10.0` is after `1.9.0`), a release
/// after its own pre-releases. `None` when either cannot be read — the
/// caller then installs nothing.
fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let (ra, pa) = parse_version(a)?;
    let (rb, pb) = parse_version(b)?;
    let width = ra.len().max(rb.len());
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    let release = (0..width)
        .map(|i| at(&ra, i).cmp(&at(&rb, i)))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal);
    Some(release.then(match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => x.cmp(y),
    }))
}

/// Whether the release tagged `latest` should replace this build: strictly
/// newer only. The check used to be `latest != current`, so a build newer
/// than the latest release (a development build, or a release published
/// out of order) was offered — and given — a downgrade.
fn should_update(latest: &str, current: &str) -> bool {
    compare_versions(latest, current) == Some(Ordering::Greater)
}

/// Run the `update` command.
///
/// When `check_only` is true, only report whether a newer version exists.
/// Otherwise, download the matching binary and replace the current executable.
pub async fn run(check_only: bool) -> anyhow::Result<()> {
    println!("Chalk v{CURRENT_VERSION}");
    println!("Checking for updates...");

    let release = match check_latest_release().await {
        Ok(r) => r,
        Err(e) => {
            warn!("Failed to check for updates: {e}");
            println!("Could not check for updates (are you offline?)");
            println!("Error: {e}");
            return Ok(());
        }
    };

    let latest = release.tag_name.trim_start_matches('v');
    if !should_update(latest, CURRENT_VERSION) {
        match compare_versions(latest, CURRENT_VERSION) {
            Some(Ordering::Less) => println!(
                "This build is newer than the latest release (v{latest}); not downgrading."
            ),
            Some(_) => println!("You are running the latest version."),
            None => println!(
                "Could not compare the latest release tag ({}) with this version; not updating.",
                release.tag_name
            ),
        }
        return Ok(());
    }

    println!("A new version is available: v{latest}");
    println!("Release: {}", release.html_url);

    if check_only {
        println!();
        println!("Run `chalk update` (without --check) to install.");
        return Ok(());
    }

    // --- self-update flow ---
    let expected = asset_name()?;
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == expected)
        .with_context(|| format!("No release asset found for this platform ({expected})"))?;

    println!("Downloading {expected}...");
    download_and_replace(&asset.browser_download_url).await?;
    println!("Updated to v{latest} successfully!");

    Ok(())
}

async fn check_latest_release() -> anyhow::Result<GitHubRelease> {
    let client = reqwest::Client::builder()
        .user_agent(format!("chalk/{CURRENT_VERSION}"))
        .build()?;

    info!("Checking GitHub for latest release");

    let release: GitHubRelease = client
        .get(GITHUB_API_URL)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    Ok(release)
}

async fn download_and_replace(url: &str) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .user_agent(format!("chalk/{CURRENT_VERSION}"))
        .build()?;

    let response = client
        .get(url)
        .send()
        .await?
        .error_for_status()
        .context("Failed to download release binary")?;

    // Stream to a temp file in the same directory as the current binary so the
    // rename is atomic (same filesystem).
    let current_exe =
        std::env::current_exe().context("Cannot determine current executable path")?;
    let exe_dir = current_exe
        .parent()
        .context("Current executable has no parent directory")?;

    let mut tmp = tempfile::NamedTempFile::new_in(exe_dir)
        .context("Failed to create temporary file for download")?;

    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("Error reading download stream")?;
        tmp.write_all(&chunk)
            .context("Error writing to temporary file")?;
    }
    tmp.flush()?;
    install_binary(tmp, &current_exe)
}

/// Put a fully written temporary file in place of `target`.
///
/// The bytes are synced to disk first, so a power cut cannot leave a renamed
/// but empty binary. On Unix the swap is one `rename(2)`, which replaces
/// `target` atomically: at every instant the path holds either the old
/// binary or the new one. It used to move the old binary aside first and
/// then rename the new one in, leaving a window with no binary at the path
/// at all — a crash there left an install with no `chalk`. Windows cannot
/// replace a running executable, so it keeps the move-aside-and-restore
/// dance.
fn install_binary(tmp: tempfile::NamedTempFile, target: &Path) -> anyhow::Result<()> {
    tmp.as_file()
        .sync_all()
        .context("Failed to sync the downloaded binary to disk")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755))
            .context("Failed to set executable permissions")?;
        tmp.persist(target)
            .map_err(|e| anyhow::anyhow!("Failed to install new binary: {}", e.error))?;
        // Make the rename itself durable. Best effort: the swap has happened.
        if let Some(dir) = target.parent() {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let dir = target
            .parent()
            .context("Current executable has no parent directory")?;
        let backup_path = dir.join(".chalk.bak");
        std::fs::rename(target, &backup_path).context("Failed to back up current binary")?;
        if let Err(e) = tmp.persist(target) {
            warn!("Failed to install new binary, restoring backup: {}", e.error);
            let _ = std::fs::rename(&backup_path, target);
            bail!("Failed to install new binary: {}", e.error);
        }
        // A running executable cannot be deleted on Windows; a leftover
        // backup is harmless and replaced by the next update.
        let _ = std::fs::remove_file(&backup_path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_name_returns_valid_name() {
        // This test verifies the function succeeds on the current platform
        let name = asset_name().expect("asset_name should succeed on this platform");
        assert!(
            name.starts_with("chalk-"),
            "asset name should start with 'chalk-'"
        );
    }

    #[test]
    fn asset_name_matches_current_platform() {
        let name = asset_name().unwrap();
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;

        match (os, arch) {
            ("linux", "x86_64") => assert_eq!(name, "chalk-x86_64-unknown-linux-gnu"),
            ("macos", "x86_64") => assert_eq!(name, "chalk-x86_64-apple-darwin"),
            ("macos", "aarch64") => assert_eq!(name, "chalk-aarch64-apple-darwin"),
            ("windows", "x86_64") => assert_eq!(name, "chalk-x86_64-pc-windows-msvc.exe"),
            _ => panic!("unexpected platform: {os}/{arch}"),
        }
    }

    #[test]
    fn github_api_url_points_to_usechalk() {
        assert!(
            GITHUB_API_URL.contains("usechalk/chalk"),
            "API URL should point to usechalk org"
        );
    }

    #[test]
    fn versions_compare_numerically_not_as_text() {
        assert_eq!(compare_versions("1.10.0", "1.9.9"), Some(Ordering::Greater));
        assert_eq!(compare_versions("v2.0.0", "1.46.0"), Some(Ordering::Greater));
        assert_eq!(compare_versions("1.46.0", "1.46.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("1.46", "1.46.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("1.47.0-rc1", "1.47.0"), Some(Ordering::Less));
        assert_eq!(compare_versions("1.47.0-rc2", "1.47.0-rc1"), Some(Ordering::Greater));
        assert_eq!(compare_versions("nightly", "1.0.0"), None);
        assert_eq!(compare_versions("1.0.0-", "1.0.0"), None);
    }

    /// `latest != current` used to install whatever the latest release was,
    /// including an older one.
    #[test]
    fn update_never_downgrades() {
        assert!(should_update("1.47.0", "1.46.0"));
        assert!(!should_update("1.45.9", "1.46.0"), "an older release is not an update");
        assert!(!should_update("1.46.0", "1.46.0"));
        assert!(!should_update("1.47.0-rc1", "1.47.0"));
        assert!(!should_update("garbage", "1.46.0"), "an unreadable tag installs nothing");
    }

    #[test]
    fn installing_replaces_the_binary_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("chalk");
        std::fs::write(&target, b"old binary").unwrap();
        let mut tmp = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        tmp.write_all(b"new binary").unwrap();
        install_binary(tmp, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new binary");
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("chalk")], "{left:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
    }

    #[test]
    fn conforms_to_tla_self_update() {
        let spec = chalk_formal::Spec::load("SelfUpdate");
        let versions = spec.strings("Versions");
        spec.assert_relation(
            "Older",
            versions,
            |v| v.clone(),
            |a, b| compare_versions(a, b) == Some(Ordering::Less),
        );
        // This build's own version must be orderable, or no update could
        // ever be offered.
        assert!(parse_version(CURRENT_VERSION).is_some());
    }
}
