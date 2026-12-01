use anyhow::{bail, Context};
use futures_util::StreamExt;
use serde::Deserialize;
use std::cmp::Ordering;
use std::io::Write;
use std::path::Path;
use tracing::info;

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
    /// Bytes in the asset, as the release lists it.
    size: u64,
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
///
/// Exits 0 only when this binary is at least the latest release (already,
/// or by installing it). A check that could not reach GitHub, or a tag that
/// cannot be compared, is an error: it used to print a message and exit 0,
/// so `chalk update && systemctl restart chalk` reported success with the
/// old binary still in place.
pub async fn run(check_only: bool) -> anyhow::Result<()> {
    run_against(GITHUB_API_URL, check_only).await
}

async fn run_against(api_url: &str, check_only: bool) -> anyhow::Result<()> {
    println!("Chalk v{CURRENT_VERSION}");
    println!("Checking for updates...");

    let release = check_latest_release(api_url)
        .await
        .context("Could not check for updates (are you offline?)")?;

    let latest = release.tag_name.trim_start_matches('v');
    if !should_update(latest, CURRENT_VERSION) {
        match compare_versions(latest, CURRENT_VERSION) {
            Some(Ordering::Less) => println!(
                "This build is newer than the latest release (v{latest}); not downgrading."
            ),
            Some(_) => println!("You are running the latest version."),
            None => bail!(
                "Could not compare the latest release tag ({}) with this version (v{CURRENT_VERSION}); not updating.",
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
    download_and_replace(&asset.browser_download_url, asset.size).await?;
    println!("Updated to v{latest} successfully!");

    Ok(())
}

/// A connection must open within this...
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// ...and, once open, data must keep arriving within this.
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The client every `chalk update` request uses. It had no timeouts, so a
/// stalled connection hung the command forever. A whole-request timeout
/// would cut off a slow but healthy download; a stall is what is bounded.
fn http_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(format!("chalk/{CURRENT_VERSION}"))
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()?)
}

async fn check_latest_release(api_url: &str) -> anyhow::Result<GitHubRelease> {
    let client = http_client()?;

    info!("Checking GitHub for latest release");

    let release: GitHubRelease = client
        .get(api_url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    Ok(release)
}

/// Refuse a download that is not the size the release lists.
///
/// A stream can end early without an error (a proxy, a captive portal, a
/// CDN hiccup), and a 200 can carry an HTML page instead of a binary. Either
/// used to be installed over a working `chalk`, leaving one that cannot run
/// — not even to update itself again.
fn verify_size(written: u64, expected: u64) -> anyhow::Result<()> {
    if written != expected {
        bail!(
            "Downloaded {written} bytes but the release lists {expected}; \
             not installing a damaged binary"
        );
    }
    Ok(())
}

async fn download_and_replace(url: &str, expected_size: u64) -> anyhow::Result<()> {
    let client = http_client()?;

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
    let mut written: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("Error reading download stream")?;
        tmp.write_all(&chunk)
            .context("Error writing to temporary file")?;
        written += chunk.len() as u64;
    }
    tmp.flush()?;
    verify_size(written, expected_size)?;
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
        super::common::sync_parent_dir(target);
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
            tracing::warn!(
                "Failed to install new binary, restoring backup: {}",
                e.error
            );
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
        assert_eq!(
            compare_versions("v2.0.0", "1.46.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_versions("1.46.0", "1.46.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("1.46", "1.46.0"), Some(Ordering::Equal));
        assert_eq!(
            compare_versions("1.47.0-rc1", "1.47.0"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_versions("1.47.0-rc2", "1.47.0-rc1"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_versions("nightly", "1.0.0"), None);
        assert_eq!(compare_versions("1.0.0-", "1.0.0"), None);
    }

    /// `latest != current` used to install whatever the latest release was,
    /// including an older one.
    #[test]
    fn update_never_downgrades() {
        assert!(should_update("1.47.0", "1.46.0"));
        assert!(
            !should_update("1.45.9", "1.46.0"),
            "an older release is not an update"
        );
        assert!(!should_update("1.46.0", "1.46.0"));
        assert!(!should_update("1.47.0-rc1", "1.47.0"));
        assert!(
            !should_update("garbage", "1.46.0"),
            "an unreadable tag installs nothing"
        );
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

        // VerifySize: a short body is refused, and the check runs before
        // the swap.
        let src = include_str!("update.rs");
        let download = &src[src.find("async fn download_and_replace(").unwrap()..];
        let download = &download[..download.find("\n}\n").unwrap()];
        let checked = verify_size(9, 10).is_err()
            && verify_size(10, 10).is_ok()
            && download.find("verify_size(") < download.find("install_binary(")
            && download.contains("verify_size(");
        spec.assert_value("VerifySize", checked);
    }

    /// A short or wrong download used to be installed over the working
    /// binary.
    #[test]
    fn a_download_of_the_wrong_size_is_not_installed() {
        let err = verify_size(1_000, 9_000_000).unwrap_err();
        assert!(err.to_string().contains("not installing"), "{err}");
        assert!(
            verify_size(0, 9_000_000).is_err(),
            "an empty body is not a binary"
        );
        assert!(verify_size(9_000_000, 9_000_000).is_ok());
    }

    /// An update check that could not reach GitHub used to exit 0.
    #[tokio::test]
    async fn a_failed_update_check_is_an_error() {
        let err = run_against("http://127.0.0.1:1/releases/latest", true)
            .await
            .expect_err("an unreachable release feed must fail the command");
        assert!(
            err.to_string().contains("Could not check for updates"),
            "{err}"
        );
    }
}
