use std::cmp::Ordering;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::cmd::flags;
use crate::dnsresolver;
use crate::remotecontrol;

pub const CURRENT_VERSION: &str = match option_env!("LITE_PLUS_AGENT_VERSION") {
    Some(v) => v,
    None => "0.2.2.2",
};

/// Plus agent GitHub release channel. Do not point at Lite-agent.
pub const REPO: &str = match option_env!("LITE_PLUS_AGENT_REPO") {
    Some(v) => v,
    None => "nuomiiiii/Lite-Plus-agent",
};

pub const RELEASE_ASSET_PREFIX: &str = "Lite-Plus-agent";
pub const RUNNER_ASSET_PREFIX: &str = "nodemgt-runner";
pub const SNAPSHOT_VERSION_PREFIX: &str = "Snapshot-";
pub const REGULAR_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
pub const RETRY_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);
pub const ASSET_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const GITHUB_API_BASE_URL: &str = "https://api.github.com";
const MAX_REDIRECTS: usize = 10;

const CONTAINER_MARKER_PATHS: &[&str] = &[
    "/.lite-plus-agent-container",
    "/.lite-agent-container",
    "/.komari-agent-container",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildTrack {
    Stable,
    Snapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub extra: u64,
    pub has_extra: bool,
    pub pre: Vec<String>,
    pub build: Vec<String>,
}

impl fmt::Display for ParsedVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.has_extra {
            write!(f, "{}.{}.{}.{}", self.major, self.minor, self.patch, self.extra)?;
        } else {
            write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        }
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        if !self.build.is_empty() {
            write!(f, "+{}", self.build.join("."))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GithubReleaseAsset {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub browser_download_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GithubRelease {
    #[serde(default)]
    pub tag_name: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub assets: Vec<GithubReleaseAsset>,
}

impl GithubRelease {
    pub fn release_timestamp(&self) -> Option<DateTime<Utc>> {
        let parse = |s: &Option<String>| -> Option<DateTime<Utc>> {
            let raw = s.as_deref()?.trim();
            if raw.is_empty() {
                return None;
            }
            DateTime::parse_from_rfc3339(raw)
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        };
        parse(&self.published_at).or_else(|| parse(&self.created_at))
    }
}

#[derive(Debug, Clone)]
pub struct SnapshotReleaseCandidate {
    pub tag_name: String,
    pub published_at: Option<DateTime<Utc>>,
    pub asset: GithubReleaseAsset,
    pub release: GithubRelease,
}

#[derive(Debug, Clone)]
pub struct StableReleaseCandidate {
    pub tag_name: String,
    pub version: ParsedVersion,
    pub asset: GithubReleaseAsset,
    pub has_asset: bool,
    pub release: GithubRelease,
}

#[derive(Debug, Clone, Default)]
pub struct ReleaseAssetDownload {
    pub owner: String,
    pub repo: String,
    pub asset_id: i64,
    pub asset_url: String,
    pub asset_byte_size: usize,
}

pub fn update_channel_configured(repo: &str) -> bool {
    let trimmed = repo.trim();
    if trimmed.is_empty() {
        return false;
    }
    !trimmed.eq_ignore_ascii_case("nuomiiiii/lite-agent")
        && !trimmed.eq_ignore_ascii_case("nuomiiiii/komari-agent")
}

pub fn is_container_env() -> bool {
    CONTAINER_MARKER_PATHS
        .iter()
        .any(|p| Path::new(p).exists())
}

pub fn detect_build_track(version: &str) -> BuildTrack {
    if version.trim().starts_with(SNAPSHOT_VERSION_PREFIX) {
        BuildTrack::Snapshot
    } else {
        BuildTrack::Stable
    }
}

pub fn next_check_delay(previous_failed: bool) -> Duration {
    if previous_failed {
        RETRY_CHECK_INTERVAL
    } else {
        REGULAR_CHECK_INTERVAL
    }
}

pub fn current_goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

pub fn current_goarch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "loongarch64" => "loong64",
        "powerpc64" => "ppc64le",
        other => other,
    }
}

pub fn expected_asset_name(goos: &str, goarch: &str) -> String {
    let ext = if goos == "windows" { ".exe" } else { "" };
    format!("{RELEASE_ASSET_PREFIX}-{goos}-{goarch}{ext}")
}

pub fn expected_asset_names(goos: &str, goarch: &str) -> Vec<String> {
    vec![expected_asset_name(goos, goarch)]
}

pub fn expected_runner_asset_name(goos: &str, goarch: &str) -> String {
    let ext = if goos == "windows" { ".exe" } else { "" };
    format!("{RUNNER_ASSET_PREFIX}-{goos}-{goarch}{ext}")
}

pub fn sibling_runner_path(agent_exe: &Path) -> Option<PathBuf> {
    if agent_exe.as_os_str().is_empty() {
        return None;
    }
    let dir = agent_exe.parent()?;
    let name = if cfg!(windows) {
        "nodemgt-runner.exe"
    } else {
        "nodemgt-runner"
    };
    Some(dir.join(name))
}

fn valid_ident_part(s: &str, allow_leading_zero_num: bool) -> bool {
    if s.is_empty() {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return false;
    }
    if !allow_leading_zero_num
        && s.len() > 1
        && s.starts_with('0')
        && s.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    true
}

fn parse_numeric_part(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid numeric version component: {s:?}"));
    }
    s.parse::<u64>()
        .map_err(|e| format!("invalid numeric version component {s:?}: {e}"))
}

/// Parses 1–3 part tolerant semver or 4-part Plus version (`0.2.2.2`), with optional `v`/`V`, `-pre`, `+build`.
pub fn parse_version(raw: &str) -> Result<ParsedVersion, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty version string".to_string());
    }
    let rest = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    let (before_build, build) = match rest.split_once('+') {
        Some((head, b)) => {
            if b.is_empty() {
                return Err(format!("empty build metadata in {raw:?}"));
            }
            let parts: Vec<String> = b.split('.').map(String::from).collect();
            for part in &parts {
                if !valid_ident_part(part, true) {
                    return Err(format!("invalid build metadata {part:?} in {raw:?}"));
                }
            }
            (head, parts)
        }
        None => (rest, Vec::new()),
    };

    let (core, pre) = match before_build.split_once('-') {
        Some((head, p)) => {
            if p.is_empty() {
                return Err(format!("empty prerelease in {raw:?}"));
            }
            let parts: Vec<String> = p.split('.').map(String::from).collect();
            for part in &parts {
                if !valid_ident_part(part, false) {
                    return Err(format!("invalid prerelease {part:?} in {raw:?}"));
                }
            }
            (head, parts)
        }
        None => (before_build, Vec::new()),
    };

    let nums: Vec<&str> = core.split('.').collect();
    match nums.len() {
        1 => Ok(ParsedVersion {
            major: parse_numeric_part(nums[0])?,
            minor: 0,
            patch: 0,
            extra: 0,
            has_extra: false,
            pre,
            build,
        }),
        2 => Ok(ParsedVersion {
            major: parse_numeric_part(nums[0])?,
            minor: parse_numeric_part(nums[1])?,
            patch: 0,
            extra: 0,
            has_extra: false,
            pre,
            build,
        }),
        3 => Ok(ParsedVersion {
            major: parse_numeric_part(nums[0])?,
            minor: parse_numeric_part(nums[1])?,
            patch: parse_numeric_part(nums[2])?,
            extra: 0,
            has_extra: false,
            pre,
            build,
        }),
        4 => Ok(ParsedVersion {
            major: parse_numeric_part(nums[0])?,
            minor: parse_numeric_part(nums[1])?,
            patch: parse_numeric_part(nums[2])?,
            extra: parse_numeric_part(nums[3])?,
            has_extra: true,
            pre,
            build,
        }),
        _ => Err(format!("invalid version {raw:?}")),
    }
}

/// Increments the fourth segment of a four-part Plus agent version.
pub fn bump_patch(raw: &str) -> Result<String, String> {
    let v = parse_version(raw)?;
    if !v.has_extra {
        return Err(format!("version {raw:?} is not a four-part version"));
    }
    Ok(format!(
        "{}.{}.{}.{}",
        v.major,
        v.minor,
        v.patch,
        v.extra + 1
    ))
}

fn is_legacy_three_part_patch(v: &ParsedVersion) -> bool {
    !v.has_extra && v.major == 2 && v.minor == 1 && (61..=99).contains(&v.patch)
}

fn split_patch_revision(v: &ParsedVersion) -> (u64, u64) {
    if is_legacy_three_part_patch(v) {
        (v.patch / 10, v.patch % 10)
    } else {
        (v.patch, v.extra)
    }
}

fn compare_prerelease(a: &[String], b: &[String]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (pa, pb) in a.iter().zip(b.iter()) {
        let na = pa.parse::<u64>().ok();
        let nb = pb.parse::<u64>().ok();
        let ord = match (na, nb) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => pa.cmp(pb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

pub fn compare_versions(a: &ParsedVersion, b: &ParsedVersion) -> Ordering {
    match a.major.cmp(&b.major) {
        Ordering::Equal => {}
        ord => return ord,
    }
    match a.minor.cmp(&b.minor) {
        Ordering::Equal => {}
        ord => return ord,
    }
    let (a_base, a_rev) = split_patch_revision(a);
    let (b_base, b_rev) = split_patch_revision(b);
    match a_base.cmp(&b_base) {
        Ordering::Equal => {}
        ord => return ord,
    }
    match a_rev.cmp(&b_rev) {
        Ordering::Equal => {}
        ord => return ord,
    }
    compare_prerelease(&a.pre, &b.pre)
}

pub fn need_update(current: &ParsedVersion, latest: &ParsedVersion) -> bool {
    compare_versions(latest, current) == Ordering::Greater
}

pub fn snapshot_needs_update(current_version: &str, latest: &SnapshotReleaseCandidate) -> bool {
    let latest_tag = latest.tag_name.trim();
    if latest_tag.is_empty() {
        return false;
    }
    latest_tag != current_version.trim()
}

pub fn find_release_asset<'a>(
    release: &'a GithubRelease,
    asset_names: &[&str],
) -> Option<&'a GithubReleaseAsset> {
    for &wanted in asset_names {
        if let Some(asset) = release.assets.iter().find(|a| a.name == wanted) {
            return Some(asset);
        }
    }
    None
}

pub fn select_latest_stable_release(
    releases: &[GithubRelease],
    asset_names: &[&str],
) -> Option<StableReleaseCandidate> {
    let mut best: Option<StableReleaseCandidate> = None;
    for release in releases {
        if release.draft || release.prerelease {
            continue;
        }
        let Ok(version) = parse_version(&release.tag_name) else {
            continue;
        };
        let (asset, has_asset) = match find_release_asset(release, asset_names) {
            Some(a) => (a.clone(), true),
            None => (GithubReleaseAsset::default(), false),
        };
        let candidate = StableReleaseCandidate {
            tag_name: release.tag_name.clone(),
            version,
            asset,
            has_asset,
            release: release.clone(),
        };
        let replace = match &best {
            None => true,
            Some(cur) => match compare_versions(&candidate.version, &cur.version) {
                Ordering::Greater => true,
                Ordering::Less => false,
                Ordering::Equal => {
                    (candidate.has_asset && !cur.has_asset)
                        || (candidate.has_asset == cur.has_asset
                            && candidate.release.release_timestamp()
                                > cur.release.release_timestamp())
                }
            },
        };
        if replace {
            best = Some(candidate);
        }
    }
    best
}

pub fn select_latest_snapshot_release(
    releases: &[GithubRelease],
    asset_names: &[&str],
) -> Option<SnapshotReleaseCandidate> {
    let mut best: Option<SnapshotReleaseCandidate> = None;
    for release in releases {
        if release.draft || !release.prerelease {
            continue;
        }
        if !release.tag_name.starts_with(SNAPSHOT_VERSION_PREFIX) {
            continue;
        }
        let Some(asset) = find_release_asset(release, asset_names) else {
            continue;
        };
        let candidate = SnapshotReleaseCandidate {
            tag_name: release.tag_name.clone(),
            published_at: release.release_timestamp(),
            asset: asset.clone(),
            release: release.clone(),
        };
        let replace = match &best {
            None => true,
            Some(cur) => match (candidate.published_at, cur.published_at) {
                (Some(a), Some(b)) if a != b => a > b,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                _ => candidate.tag_name > cur.tag_name,
            },
        };
        if replace {
            best = Some(candidate);
        }
    }
    best
}

fn split_repo_slug(repo: &str) -> Result<(String, String), String> {
    let trimmed = repo.trim().trim_matches('/');
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(format!("invalid GitHub repository slug: {repo:?}"));
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return Err(format!("invalid GitHub repository slug: {repo:?}"));
    }
    Ok((owner.to_string(), name.to_string()))
}

fn build_github_api_url(
    api_base: &str,
    segments: &[&str],
    query: &[(&str, &str)],
) -> Result<Url, String> {
    let mut url = Url::parse(api_base.trim())
        .map_err(|e| format!("invalid GitHub API base URL {api_base:?}: {e}"))?;
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| format!("GitHub API base URL cannot be a base: {api_base:?}"))?;
        path.pop_if_empty();
        for seg in segments {
            path.push(seg);
        }
    }
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }
    Ok(url)
}

pub async fn list_github_releases_from(
    client: &reqwest::Client,
    api_base: &str,
    repo: &str,
    token: Option<&str>,
) -> Result<Vec<GithubRelease>, String> {
    let (owner, name) = split_repo_slug(repo)?;
    let mut all = Vec::new();
    for page in 1u32.. {
        let page_s = page.to_string();
        let url = build_github_api_url(
            api_base,
            &["repos", &owner, &name, "releases"],
            &[("per_page", "100"), ("page", &page_s)],
        )?;
        let mut req = client
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", RELEASE_ASSET_PREFIX);
        if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("fetch releases page {page}: {e}"))?;
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("read releases page {page}: {e}"))?;
        if !status.is_success() {
            return Err(format!(
                "GitHub releases API returned {}: {}",
                status,
                String::from_utf8_lossy(&body)
            ));
        }
        let batch: Vec<GithubRelease> = serde_json::from_slice(&body)
            .map_err(|e| format!("decode GitHub releases page {page}: {e}"))?;
        let count = batch.len();
        all.extend(batch);
        if count < 100 {
            break;
        }
    }
    Ok(all)
}

fn same_host(a: &Url, b: &Url) -> bool {
    let host_a = a.host_str().unwrap_or("");
    let host_b = b.host_str().unwrap_or("");
    host_a.eq_ignore_ascii_case(host_b) && a.port_or_known_default() == b.port_or_known_default()
}

/// Streams a release asset directly into a sibling temp file and atomically swaps `cmd_path`.
/// Follows up to 10 redirects and strips `Authorization` whenever the host changes.
pub async fn stream_update_binary_to_with_client(
    client: &reqwest::Client,
    api_base: &str,
    download: &ReleaseAssetDownload,
    cmd_path: &Path,
    token: Option<&str>,
) -> Result<(), String> {
    let token = token.map(str::trim).filter(|s| !s.is_empty());
    let use_api = token.is_some()
        && !download.owner.is_empty()
        && !download.repo.is_empty()
        && download.asset_id > 0;

    let mut current_url = if use_api {
        let asset_id_s = download.asset_id.to_string();
        build_github_api_url(
            api_base,
            &[
                "repos",
                &download.owner,
                &download.repo,
                "releases",
                "assets",
                &asset_id_s,
            ],
            &[],
        )?
    } else if !download.asset_url.trim().is_empty() {
        let raw = download.asset_url.trim();
        Url::parse(raw).map_err(|e| format!("invalid asset URL {raw:?}: {e}"))?
    } else {
        return Err("missing release asset download URL".to_string());
    };
    let mut auth_header: Option<String> = if use_api {
        token.map(|t| format!("Bearer {t}"))
    } else {
        None
    };

    let mut final_resp = None;
    for hop in 0..=MAX_REDIRECTS {
        let mut req = client
            .get(current_url.clone())
            .header("User-Agent", RELEASE_ASSET_PREFIX);
        if use_api && hop == 0 {
            req = req.header("Accept", "application/octet-stream");
        }
        if let Some(ref auth) = auth_header {
            req = req.header("Authorization", auth.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("download release asset: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            if hop == MAX_REDIRECTS {
                return Err(format!("stopped after {MAX_REDIRECTS} redirects"));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("redirect {status} missing Location header"))?;
            let next_url = current_url
                .join(loc)
                .map_err(|e| format!("invalid redirect location {loc:?}: {e}"))?;
            if !same_host(&current_url, &next_url) {
                auth_header = None;
            }
            current_url = next_url;
            continue;
        }
        if !status.is_success() {
            let body = resp.bytes().await.unwrap_or_default();
            let snippet: String = String::from_utf8_lossy(&body).chars().take(256).collect();
            return Err(format!("release download failed ({status}): {snippet}"));
        }
        final_resp = Some(resp);
        break;
    }

    let mut resp = final_resp.ok_or_else(|| "release download returned no response".to_string())?;
    let content_length = resp.content_length();

    let dir = cmd_path.parent().unwrap_or_else(|| Path::new("."));
    let base = cmd_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(RELEASE_ASSET_PREFIX);
    let nonce: u64 = rand::random();
    let tmp_path = dir.join(format!(".{base}.new-{nonce:016x}"));

    let write_res: Result<usize, String> = async {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("create temp update file {}: {e}", tmp_path.display()))?;
        let mut written: usize = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("read release asset stream: {e}"))?
        {
            file.write_all(&chunk)
                .map_err(|e| format!("write temp update file: {e}"))?;
            written += chunk.len();
        }
        file.flush()
            .map_err(|e| format!("flush temp update file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp update file: {e}"))?;
        Ok(written)
    }
    .await;

    let written = match write_res {
        Ok(n) => n,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if written == 0 {
        let _ = fs::remove_file(&tmp_path);
        return Err("incomplete release download: received 0 bytes".to_string());
    }
    if download.asset_byte_size > 0 && written != download.asset_byte_size {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "incomplete release download: wrote {written} bytes, expected {}",
            download.asset_byte_size
        ));
    }
    if let Some(expected_len) = content_length {
        if written as u64 != expected_len {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "incomplete release download: wrote {written} bytes, content-length {expected_len}"
            ));
        }
    }

    if let Err(err) = apply_executable_mode(&tmp_path, cmd_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = swap_executable_file(&tmp_path, cmd_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(unix)]
fn apply_executable_mode(tmp_path: &Path, existing_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(existing_path)
        .map(|m| m.permissions().mode())
        .unwrap_or(0o755);
    let mode = if mode == 0 { 0o755 } else { mode };
    fs::set_permissions(tmp_path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod temp update file: {e}"))
}

#[cfg(not(unix))]
fn apply_executable_mode(_tmp_path: &Path, _existing_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
pub fn swap_executable_file(tmp_path: &Path, target_path: &Path) -> Result<(), String> {
    fs::rename(tmp_path, target_path).map_err(|e| format!("replace executable: {e}"))
}

#[cfg(windows)]
pub fn swap_executable_file(tmp_path: &Path, target_path: &Path) -> Result<(), String> {
    let dir = target_path.parent().unwrap_or_else(|| Path::new("."));
    let base = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(RELEASE_ASSET_PREFIX);
    let old_path = dir.join(format!(".{base}.old"));
    let _ = fs::remove_file(&old_path);
    let moved_old = if target_path.exists() {
        fs::rename(target_path, &old_path)
            .map_err(|e| format!("move current executable aside: {e}"))?;
        true
    } else {
        false
    };
    if let Err(err) = fs::rename(tmp_path, target_path) {
        if moved_old {
            let _ = fs::rename(&old_path, target_path);
        }
        return Err(format!("move updated executable into place: {err}"));
    }
    let _ = fs::remove_file(&old_path);
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn swap_executable_file(tmp_path: &Path, target_path: &Path) -> Result<(), String> {
    fs::rename(tmp_path, target_path).map_err(|e| format!("replace executable: {e}"))
}

pub fn persist_remote_control_before_replace(cmd_path: &Path) -> Result<(), String> {
    let Some(state_path) = remotecontrol::path_for_executable(cmd_path) else {
        return Err("cannot determine remote-control state path".to_string());
    };
    remotecontrol::write_atomic(&state_path, flags::global().remote_control_enabled)
}

pub async fn replace_agent_binary_with_client(
    client: &reqwest::Client,
    api_base: &str,
    download: &ReleaseAssetDownload,
    cmd_path: &Path,
    token: Option<&str>,
) -> Result<(), String> {
    persist_remote_control_before_replace(cmd_path)?;
    stream_update_binary_to_with_client(client, api_base, download, cmd_path, token).await
}

/// Updates sibling `nodemgt-runner` if both the sibling binary and a matching release asset exist.
pub async fn update_sibling_runner_if_present(
    client: &reqwest::Client,
    api_base: &str,
    release: &GithubRelease,
    cmd_path: &Path,
    owner: &str,
    repo: &str,
    goos: &str,
    goarch: &str,
    token: Option<&str>,
) -> Result<bool, String> {
    let Some(runner_path) = sibling_runner_path(cmd_path) else {
        return Ok(false);
    };
    if !runner_path.is_file() {
        return Ok(false);
    }
    let asset_name = expected_runner_asset_name(goos, goarch);
    let Some(asset) = find_release_asset(release, &[asset_name.as_str()]) else {
        return Ok(false);
    };
    let download = ReleaseAssetDownload {
        owner: owner.to_string(),
        repo: repo.to_string(),
        asset_id: asset.id,
        asset_url: asset.browser_download_url.clone(),
        asset_byte_size: asset.size.max(0) as usize,
    };
    stream_update_binary_to_with_client(client, api_base, &download, &runner_path, token).await?;
    Ok(true)
}

pub fn should_skip_container_update(track: BuildTrack, in_container: bool) -> bool {
    track == BuildTrack::Snapshot && in_container
}

/// Resolves symlinked executable paths to their real install target (matching Go
/// `os.Lstat` + `filepath.EvalSymlinks`) and strips any Windows `\\?\` prefix.
pub fn resolve_update_executable_path(cmd_path: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(cmd_path)
        .map_err(|e| format!("stat current executable {}: {e}", cmd_path.display()))?;
    let resolved = if meta.file_type().is_symlink() {
        fs::canonicalize(cmd_path)
            .map_err(|e| format!("resolve executable symlink {}: {e}", cmd_path.display()))?
    } else {
        cmd_path.to_path_buf()
    };
    Ok(PathBuf::from(
        crate::relocate::layout::strip_windows_verbatim_prefix(&resolved.to_string_lossy()),
    ))
}

pub async fn check_and_update() -> Result<(), String> {
    if !update_channel_configured(REPO) {
        eprintln!("Auto-update channel is not configured for Plus agent, skipping.");
        return Ok(());
    }

    let track = detect_build_track(CURRENT_VERSION);
    if should_skip_container_update(track, is_container_env()) {
        eprintln!(
            "Snapshot agent is running in a container; skip binary self-update. Refresh the ghcr.io image tagged 'snapshot' instead."
        );
        return Ok(());
    }

    let current_stable = if track == BuildTrack::Stable {
        Some(parse_version(CURRENT_VERSION)?)
    } else {
        None
    };

    let goos = current_goos();
    let goarch = current_goarch();
    let asset_names_owned = expected_asset_names(goos, goarch);
    let asset_names: Vec<&str> = asset_names_owned.iter().map(String::as_str).collect();
    let token = std::env::var("GITHUB_TOKEN").ok();
    let (owner, repo_name) = split_repo_slug(REPO)?;

    let api_client = dnsresolver::get_http_client(Duration::from_secs(60));
    let releases =
        list_github_releases_from(&api_client, GITHUB_API_BASE_URL, REPO, token.as_deref()).await?;

    let (target_tag, asset, release) = match track {
        BuildTrack::Snapshot => {
            let Some(cand) = select_latest_snapshot_release(&releases, &asset_names) else {
                return Ok(());
            };
            if !snapshot_needs_update(CURRENT_VERSION, &cand) {
                return Ok(());
            }
            (cand.tag_name, cand.asset, cand.release)
        }
        BuildTrack::Stable => {
            let current = current_stable.expect("stable track version parsed above");
            let Some(cand) = select_latest_stable_release(&releases, &asset_names) else {
                return Ok(());
            };
            if !need_update(&current, &cand.version) {
                return Ok(());
            }
            if !cand.has_asset {
                return Err(format!(
                    "release {} does not yet have asset {}",
                    cand.tag_name, asset_names[0]
                ));
            }
            (cand.tag_name, cand.asset, cand.release)
        }
    };

    let raw_cmd_path = std::env::current_exe()
        .map_err(|e| format!("resolve current executable path: {e}"))?;
    let cmd_path = resolve_update_executable_path(&raw_cmd_path)?;
    let download = ReleaseAssetDownload {
        owner: owner.clone(),
        repo: repo_name.clone(),
        asset_id: asset.id,
        asset_url: asset.browser_download_url.clone(),
        asset_byte_size: asset.size.max(0) as usize,
    };

    eprintln!(
        "Updating Lite-Plus-agent from {} to {} ({})...",
        CURRENT_VERSION, target_tag, asset.name
    );
    let dl_client = dnsresolver::build_http_client_no_redirect(ASSET_DOWNLOAD_TIMEOUT);
    replace_agent_binary_with_client(
        &dl_client,
        GITHUB_API_BASE_URL,
        &download,
        &cmd_path,
        token.as_deref(),
    )
    .await?;

    match update_sibling_runner_if_present(
        &dl_client,
        GITHUB_API_BASE_URL,
        &release,
        &cmd_path,
        &owner,
        &repo_name,
        goos,
        goarch,
        token.as_deref(),
    )
    .await
    {
        Ok(true) => eprintln!("Updated sibling nodemgt-runner alongside Lite-Plus-agent."),
        Ok(false) => {}
        Err(err) => eprintln!("[WARN] Failed to update sibling nodemgt-runner: {err}"),
    }

    eprintln!(
        "Successfully updated to {}. Exiting with code 42 to trigger restart.",
        target_tag
    );
    std::process::exit(42);
}

pub async fn do_update_works(mut initial_failed: bool) {
    loop {
        let delay = next_check_delay(initial_failed);
        tokio::time::sleep(delay).await;
        match check_and_update().await {
            Ok(()) => initial_failed = false,
            Err(err) => {
                eprintln!("[ERROR] Auto-update check failed: {err}");
                initial_failed = true;
            }
        }
    }
}
