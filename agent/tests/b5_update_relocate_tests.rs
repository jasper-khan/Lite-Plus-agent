use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use lite_plus_agent::cmd::flags::{self, Config};
use lite_plus_agent::relocate::controller::{
    decode_nssm_output, launchd_plist, quote_unit_arg, service_from_cgroup, systemd_unit,
    with_disable_thp, Controller, Spec,
};
use lite_plus_agent::relocate::execpath::{
    binary_path_runs_executable, first_command_token, looks_like_nssm,
};
use lite_plus_agent::relocate::{
    detect_plan, do_relocate_with, retire_leftover_legacy_with, seed_remote_control_state, Layout,
    Plan,
};
use lite_plus_agent::remotecontrol;
use lite_plus_agent::update::{
    bump_patch, detect_build_track, expected_asset_name, expected_asset_names,
    expected_runner_asset_name, find_release_asset, need_update, next_check_delay, parse_version,
    replace_agent_binary_with_client, select_latest_snapshot_release, select_latest_stable_release,
    snapshot_needs_update, stream_update_binary_to_with_client, update_channel_configured,
    update_sibling_runner_if_present, BuildTrack, GithubRelease, GithubReleaseAsset,
    ReleaseAssetDownload, SnapshotReleaseCandidate, CURRENT_VERSION, REPO,
};

fn test_release(
    tag: &str,
    prerelease: bool,
    draft: bool,
    published_at: &str,
    asset_names: &[&str],
) -> GithubRelease {
    let assets = asset_names
        .iter()
        .enumerate()
        .map(|(i, name)| GithubReleaseAsset {
            id: (i + 1) as i64,
            name: (*name).to_string(),
            size: 1024,
            browser_download_url: format!("https://example.com/{name}"),
        })
        .collect();
    GithubRelease {
        tag_name: tag.to_string(),
        name: tag.to_string(),
        body: tag.to_string(),
        draft,
        prerelease,
        html_url: format!("https://example.com/{tag}"),
        published_at: Some(published_at.to_string()),
        created_at: None,
        assets,
    }
}

#[test]
fn test_update_version_parsing_comparison_and_selection() {
    assert_eq!(CURRENT_VERSION, "0.2.2.2");
    assert_eq!(REPO, "nuomiiiii/Lite-Plus-agent");

    assert!(!update_channel_configured(""));
    assert!(!update_channel_configured("nuomiiiii/Lite-agent"));
    assert!(!update_channel_configured("nuomiiiii/komari-agent"));
    assert!(update_channel_configured("acme/lite-plus-agent"));
    assert!(update_channel_configured(REPO));

    // parse_version
    for (input, want) in [
        ("v1.2.3", Some("1.2.3")),
        ("V1.2.3", Some("1.2.3")),
        ("1.2.3-beta.1", Some("1.2.3-beta.1")),
        ("v1.2.3+meta", Some("1.2.3+meta")),
        ("1.2.3-pre.1+build.123", Some("1.2.3-pre.1+build.123")),
        ("2.1.11.0", Some("2.1.11.0")),
        ("v2.1.11.1+meta", Some("2.1.11.1+meta")),
        ("  v2.0.0  ", Some("2.0.0")),
        ("invalid", None),
    ] {
        match want {
            Some(expected) => assert_eq!(parse_version(input).unwrap().to_string(), expected),
            None => assert!(parse_version(input).is_err()),
        }
    }

    // bump_patch
    assert_eq!(bump_patch("0.0.0.1").unwrap(), "0.0.0.2");
    assert_eq!(bump_patch("0.0.0.1+abc1234").unwrap(), "0.0.0.2");
    assert!(bump_patch("1.2.3").is_err());

    // need_update including legacy 2.1.61..=2.1.99 revision rule & 4-part versions
    for (cur_s, lat_s, want) in [
        ("1.0.0", "1.0.1", true),
        ("v1.0.0", "1.1.0", true),
        ("1.2.3", "1.2.3", false),
        ("1.2.4", "1.2.3", false),
        ("1.2.3-beta", "1.2.3", true),
        ("1.2.3", "1.2.3-beta", false),
        ("0.0.5", "0.0.6+build.1", true),
        ("0.0.6", "v0.0.6+build.1", false),
        ("2.1.6+65a346e", "2.1.61", true),
        ("2.1.61+be3daa4", "2.1.61", false),
        ("2.1.61", "2.1.62", true),
        ("2.1.62", "2.1.7", true),
        ("2.1.7", "2.1.62", false),
        ("2.1.79", "2.1.8", true),
        ("2.1.8", "2.1.79", false),
        ("2.1.99", "2.1.10", true),
        ("2.1.11", "2.1.11.0", false),
        ("2.1.11.0", "2.1.11", false),
        ("2.1.11", "2.1.11.1", true),
        ("2.1.11.1+current", "2.2.0.0", true),
        ("0.2.2.2+abc", "0.2.2.2", false),
        ("0.2.2.2", "0.2.2.3", true),
    ] {
        let cur = parse_version(cur_s).unwrap();
        let lat = parse_version(lat_s).unwrap();
        assert_eq!(need_update(&cur, &lat), want, "{cur_s} -> {lat_s}");
    }

    // Track detection & delays & asset naming
    assert_eq!(detect_build_track("v1.2.3"), BuildTrack::Stable);
    assert_eq!(
        detect_build_track("Snapshot-2607061200"),
        BuildTrack::Snapshot
    );
    assert_eq!(next_check_delay(false), Duration::from_secs(6 * 3600));
    assert_eq!(next_check_delay(true), Duration::from_secs(15 * 60));
    assert_eq!(
        expected_asset_name("linux", "amd64"),
        "Lite-Plus-agent-linux-amd64"
    );
    assert_eq!(
        expected_asset_name("windows", "amd64"),
        "Lite-Plus-agent-windows-amd64.exe"
    );
    assert_eq!(
        expected_runner_asset_name("linux", "amd64"),
        "nodemgt-runner-linux-amd64"
    );

    let komari_rel = test_release(
        "2.3.0.0",
        false,
        false,
        "2026-07-06T12:00:00Z",
        &["komari-agent-linux-amd64"],
    );
    let names = expected_asset_names("linux", "amd64");
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert!(find_release_asset(&komari_rel, &refs).is_none());

    // Stable selection waits for newest release asset & honors legacy revision ordering
    let stable_rels = vec![
        test_release("2.1.62", false, false, "2026-07-27T03:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
        test_release("2.1.7", false, false, "2026-07-27T02:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
        test_release("2.1.79", false, false, "2026-07-27T01:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
        test_release("2.1.8", false, false, "2026-07-27T00:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
    ];
    let best_stable = select_latest_stable_release(&stable_rels, &refs).unwrap();
    assert_eq!(best_stable.tag_name, "2.1.8");

    let wait_rels = vec![
        test_release("2.1.6", false, false, "2026-07-24T00:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
        test_release("2.1.61", false, false, "2026-07-24T01:00:00Z", &["Lite-Plus-agent-linux-arm64"]),
    ];
    let wait_cand = select_latest_stable_release(&wait_rels, &refs).unwrap();
    assert_eq!(wait_cand.tag_name, "2.1.61");
    assert!(!wait_cand.has_asset);

    // Snapshot selection & tie-break
    let snap_rels = vec![
        test_release("v9.9.9", false, false, "2026-07-06T17:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
        test_release("Snapshot-2607061400", true, true, "2026-07-06T16:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
        test_release("Snapshot-2607061200", true, false, "2026-07-06T12:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
        test_release("Snapshot-2607061201", true, false, "2026-07-06T12:00:00Z", &["Lite-Plus-agent-linux-amd64"]),
    ];
    let best_snap = select_latest_snapshot_release(&snap_rels, &refs).unwrap();
    assert_eq!(best_snap.tag_name, "Snapshot-2607061201");
    assert!(!snapshot_needs_update(
        "Snapshot-2607061201",
        &SnapshotReleaseCandidate {
            tag_name: "Snapshot-2607061201".to_string(),
            published_at: None,
            asset: GithubReleaseAsset::default(),
            release: GithubRelease::default(),
        }
    ));
    assert!(snapshot_needs_update("Snapshot-2607061100", &best_snap));
}

async fn spawn_http_server<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(&str, &HashMap<String, String>) -> (u16, Vec<(String, String)>, Vec<u8>)
        + Send
        + Sync
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("/");
            let mut headers = HashMap::new();
            for line in req.lines().skip(1) {
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            let (code, resp_headers, body) = handler(path, &headers);
            let reason = match code {
                200 => "OK",
                302 => "Found",
                502 => "Bad Gateway",
                _ => "Error",
            };
            let mut head = format!(
                "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in resp_headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
    });
    (base, handle)
}

#[tokio::test]
async fn test_update_streaming_replace_auth_redirect_and_sibling_runner() {
    let payload: Vec<u8> = b"lite-plus-agent-binary-chunk-".repeat(256);
    let runner_payload: Vec<u8> = b"nodemgt-runner-v2-payload-".repeat(64);

    let cdn_auth_seen = std::sync::Arc::new(Mutex::new(String::new()));
    let cdn_auth_clone = cdn_auth_seen.clone();
    let payload_cdn = payload.clone();
    let runner_cdn = runner_payload.clone();
    let (cdn_url, cdn_handle) = spawn_http_server(move |path, headers| {
        if let Some(a) = headers.get("authorization") {
            *cdn_auth_clone.lock().unwrap() = a.clone();
        }
        match path {
            "/ok" => (200, vec![], payload_cdn.clone()),
            "/truncated" => (200, vec![], payload_cdn[..64].to_vec()),
            "/runner" => (200, vec![], runner_cdn.clone()),
            _ => (502, vec![], b"upstream error".to_vec()),
        }
    })
    .await;

    let api_auth_seen = std::sync::Arc::new(Mutex::new(String::new()));
    let api_accept_seen = std::sync::Arc::new(Mutex::new(String::new()));
    let api_path_seen = std::sync::Arc::new(Mutex::new(String::new()));
    let (a1, a2, a3) = (
        api_auth_seen.clone(),
        api_accept_seen.clone(),
        api_path_seen.clone(),
    );
    let redirect_target = format!("{cdn_url}/ok");
    // Use `localhost` vs `127.0.0.1` or different port so `same_host` sees distinct host:port!
    let (api_url, api_handle) = spawn_http_server(move |path, headers| {
        *a3.lock().unwrap() = path.to_string();
        if let Some(a) = headers.get("authorization") {
            *a1.lock().unwrap() = a.clone();
        }
        if let Some(a) = headers.get("accept") {
            *a2.lock().unwrap() = a.clone();
        }
        (
            302,
            vec![("Location".to_string(), redirect_target.clone())],
            vec![],
        )
    })
    .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Lite-Plus-agent");
    fs::write(&exe, b"old-binary").unwrap();

    // 1. Truncated download must fail without overwriting original binary or leaving temp files.
    let err = stream_update_binary_to_with_client(
        &client,
        &api_url,
        &ReleaseAssetDownload {
            asset_url: format!("{cdn_url}/truncated"),
            asset_byte_size: payload.len(),
            ..Default::default()
        },
        &exe,
        None,
    )
    .await
    .unwrap_err();
    assert!(err.contains("incomplete release download"), "got: {err}");
    assert_eq!(fs::read(&exe).unwrap(), b"old-binary");

    // 2. Non-200 fails cleanly.
    assert!(stream_update_binary_to_with_client(
        &client,
        &api_url,
        &ReleaseAssetDownload {
            asset_url: format!("{cdn_url}/fail"),
            asset_byte_size: payload.len(),
            ..Default::default()
        },
        &exe,
        None,
    )
    .await
    .is_err());

    // 3. replace_agent_binary persists remote-control.state, sends Bearer token to API, and strips Authorization on cross-host redirect.
    let prev_cfg = flags::global();
    flags::set_global(Config {
        remote_control_enabled: true,
        ..Default::default()
    });
    replace_agent_binary_with_client(
        &client,
        &api_url,
        &ReleaseAssetDownload {
            owner: "acme".to_string(),
            repo: "private-agent".to_string(),
            asset_id: 99,
            asset_url: "https://unused.example/asset".to_string(),
            asset_byte_size: payload.len(),
        },
        &exe,
        Some("ghp_secret_token"),
    )
    .await
    .unwrap();
    flags::set_global(prev_cfg);

    assert_eq!(
        *api_path_seen.lock().unwrap(),
        "/repos/acme/private-agent/releases/assets/99"
    );
    assert_eq!(*api_auth_seen.lock().unwrap(), "Bearer ghp_secret_token");
    assert_eq!(*api_accept_seen.lock().unwrap(), "application/octet-stream");
    assert_eq!(
        *cdn_auth_seen.lock().unwrap(),
        "",
        "Authorization must be stripped on cross-host redirect"
    );
    assert_eq!(fs::read(&exe).unwrap(), payload);
    let rc_state = remotecontrol::read(&remotecontrol::path_for_executable(&exe).unwrap()).unwrap();
    assert_eq!(rc_state, Some(true));

    // No leftover .new-* temp files
    for entry in fs::read_dir(dir.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".new-"), "leftover temp file {name}");
    }

    // 4. Sibling nodemgt-runner update (§2.6 item 3)
    let runner_name = if cfg!(windows) {
        "nodemgt-runner.exe"
    } else {
        "nodemgt-runner"
    };
    let runner_path = dir.path().join(runner_name);
    let rel = GithubRelease {
        tag_name: "0.2.2.3".to_string(),
        assets: vec![GithubReleaseAsset {
            id: 2,
            name: expected_runner_asset_name("linux", "amd64"),
            size: runner_payload.len() as i64,
            browser_download_url: format!("{cdn_url}/runner"),
        }],
        ..Default::default()
    };
    // Absent sibling -> Ok(false)
    assert!(!update_sibling_runner_if_present(
        &client,
        &api_url,
        &rel,
        &exe,
        "acme",
        "private-agent",
        "linux",
        "amd64",
        None,
    )
    .await
    .unwrap());

    // Present sibling -> Ok(true) and replaced atomically
    fs::write(&runner_path, b"old-runner").unwrap();
    assert!(update_sibling_runner_if_present(
        &client,
        &api_url,
        &rel,
        &exe,
        "acme",
        "private-agent",
        "linux",
        "amd64",
        None,
    )
    .await
    .unwrap());
    assert_eq!(fs::read(&runner_path).unwrap(), runner_payload);

    api_handle.abort();
    cdn_handle.abort();
}

#[derive(Default)]
struct FakeController {
    detected: Option<String>,
    legacy: bool,
    running: Mutex<HashMap<String, bool>>,
    prevented: Mutex<Vec<String>>,
    disabled: Mutex<Vec<String>>,
    removed: Mutex<Vec<String>>,
    installed: Mutex<Option<Spec>>,
    started: Mutex<Vec<String>>,
    collect_spec: Spec,
    start_err: Option<String>,
}

impl Controller for FakeController {
    fn detect_service(&self, _executable: &str) -> Option<String> {
        self.detected.clone()
    }
    fn legacy_service_exists(&self, name: &str) -> bool {
        self.legacy && name == "komari-agent"
    }
    fn collect(&self, _name: &str) -> Result<Spec, String> {
        Ok(self.collect_spec.clone())
    }
    fn install(&self, next: &Spec) -> Result<(), String> {
        *self.installed.lock().unwrap() = Some(next.clone());
        Ok(())
    }
    fn start(&self, name: &str) -> Result<(), String> {
        if let Some(ref e) = self.start_err {
            return Err(e.clone());
        }
        self.started.lock().unwrap().push(name.to_string());
        self.running.lock().unwrap().insert(name.to_string(), true);
        Ok(())
    }
    fn running(&self, name: &str) -> bool {
        self.running.lock().unwrap().get(name).copied().unwrap_or(false)
    }
    fn prevent_restart(&self, name: &str) -> Result<(), String> {
        self.prevented.lock().unwrap().push(name.to_string());
        Ok(())
    }
    fn disable_no_stop(&self, name: &str) -> Result<(), String> {
        self.disabled.lock().unwrap().push(name.to_string());
        Ok(())
    }
    fn stop_disable_remove(&self, name: &str) -> Result<(), String> {
        self.removed.lock().unwrap().push(name.to_string());
        self.running.lock().unwrap().insert(name.to_string(), false);
        Ok(())
    }
}

#[test]
fn test_relocate_lifecycle_sidecars_sibling_runner_and_unit_formatters() {
    // detect_plan across OSes
    let p = detect_plan("linux", "/opt/komari/agent", "/root", "").unwrap();
    assert_eq!(p.from.service, "komari-agent");
    assert_eq!(p.to.dir, "/opt/lite-plus-agent");
    assert!(detect_plan("linux", "/opt/lite-plus-agent/Lite-Plus-agent", "/root", "").is_none());

    // Skip container, custom service, missing legacy
    let ctrl_legacy = FakeController {
        legacy: true,
        ..Default::default()
    };
    assert!(
        !do_relocate_with(
            "linux",
            "/opt/komari/agent",
            &["/opt/komari/agent".into()],
            &[],
            &ctrl_legacy,
            |p| p == Path::new("/.lite-agent-container"),
            detect_plan,
            Duration::from_millis(50),
        )
        .unwrap()
    );
    let ctrl_custom = FakeController {
        detected: Some("shop-agent".into()),
        legacy: true,
        ..Default::default()
    };
    assert!(
        !do_relocate_with(
            "linux",
            "/opt/komari/agent",
            &["/opt/komari/agent".into()],
            &[],
            &ctrl_custom,
            |_| false,
            detect_plan,
            Duration::from_millis(50),
        )
        .unwrap()
    );
    assert!(
        !do_relocate_with(
            "linux",
            "/opt/komari/agent",
            &["/opt/komari/agent".into()],
            &[],
            &FakeController::default(),
            |_| false,
            detect_plan,
            Duration::from_millis(50),
        )
        .unwrap()
    );

    // Full relocation preserving sidecars + sibling nodemgt-runner + remote-control.state
    let old_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let old_s = old_dir.path().to_string_lossy().into_owned();
    let new_s = new_dir.path().to_string_lossy().into_owned();
    let src_bin = old_dir.path().join("agent");
    fs::write(&src_bin, b"komari-agent-2.2.0.3-overwritten-as-2.3.0.0").unwrap();
    fs::write(
        old_dir.path().join("auto-discovery.json"),
        br#"{"uuid":"node-1","token":"keep-tok"}"#,
    )
    .unwrap();
    fs::write(old_dir.path().join("net_static.json"), br#"{"interfaces":{}}"#).unwrap();
    fs::write(old_dir.path().join("node.json"), br#"{"endpoint":"panel.example"}"#).unwrap();
    fs::write(old_dir.path().join("agent.env"), b"AGENT_TOKEN=keep-tok\n").unwrap();
    fs::write(old_dir.path().join("nodemgt-runner"), b"runner-binary-bytes").unwrap();

    let ctrl = FakeController {
        legacy: true,
        detected: Some("komari-agent".into()),
        collect_spec: Spec {
            args: vec![
                "-e".into(),
                "panel.example".into(),
                "-t".into(),
                "keep-tok".into(),
                "--config".into(),
                old_dir.path().join("node.json").to_string_lossy().into_owned(),
            ],
            environment: vec!["AGENT_TOKEN=keep-tok".into()],
            environment_files: vec![old_dir
                .path()
                .join("agent.env")
                .to_string_lossy()
                .into_owned()],
            ..Default::default()
        },
        ..Default::default()
    };

    let old_s_c = old_s.clone();
    let new_s_c = new_s.clone();
    let ok = do_relocate_with(
        "linux",
        &src_bin.to_string_lossy(),
        &[src_bin.to_string_lossy().into_owned()],
        &[],
        &ctrl,
        |_| false,
        move |_, _, _, _| {
            Some(Plan {
                from: Layout {
                    dir: old_s_c.clone(),
                    binary_name: "agent".into(),
                    service: "komari-agent".into(),
                    plist_label: String::new(),
                    user: false,
                },
                to: Layout {
                    dir: new_s_c.clone(),
                    binary_name: "Lite-Plus-agent".into(),
                    service: "lite-plus-agent".into(),
                    plist_label: String::new(),
                    user: false,
                },
            })
        },
        Duration::from_secs(1),
    )
    .unwrap();
    assert!(ok);
    assert!(ctrl.removed.lock().unwrap().is_empty());
    assert_eq!(*ctrl.disabled.lock().unwrap(), vec!["komari-agent"]);
    let installed = ctrl.installed.lock().unwrap().clone().unwrap();
    assert!(installed.binary.ends_with("Lite-Plus-agent"));
    assert_eq!(installed.work_dir, new_s);
    assert_eq!(
        fs::read(new_dir.path().join("nodemgt-runner")).unwrap(),
        b"runner-binary-bytes"
    );
    assert_eq!(
        remotecontrol::read(&new_dir.path().join(remotecontrol::STATE_FILE_NAME)).unwrap(),
        Some(true)
    );

    // Retire leftover legacy service once running from modern layout
    let retire_ctrl = FakeController {
        legacy: true,
        detected: Some("lite-plus-agent".into()),
        ..Default::default()
    };
    retire_leftover_legacy_with(
        "linux",
        &new_dir.path().join("Lite-Plus-agent").to_string_lossy(),
        &retire_ctrl,
        |_| false,
        |_, _, _, _| None,
    )
    .unwrap();
    assert_eq!(*retire_ctrl.removed.lock().unwrap(), vec!["komari-agent"]);

    // Reject incomplete legacy auto-discovery identity
    let bad_dir = tempfile::tempdir().unwrap();
    fs::write(bad_dir.path().join("auto-discovery.json"), br#"{"uuid":"u"}"#).unwrap();
    let bad_s = bad_dir.path().to_string_lossy().into_owned();
    let bad_ctrl = FakeController {
        legacy: true,
        detected: Some("komari-agent".into()),
        collect_spec: Spec {
            args: vec!["-e".into(), "panel.example".into(), "--auto-discovery".into(), "k".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let bad_res = do_relocate_with(
        "linux",
        &bad_dir.path().join("agent").to_string_lossy(),
        &["agent".into(), "--auto-discovery".into(), "k".into()],
        &[],
        &bad_ctrl,
        |_| false,
        move |_, _, _, _| {
            Some(Plan {
                from: Layout {
                    dir: bad_s.clone(),
                    binary_name: "agent".into(),
                    service: "komari-agent".into(),
                    plist_label: String::new(),
                    user: false,
                },
                to: Layout {
                    dir: new_s.clone(),
                    binary_name: "Lite-Plus-agent".into(),
                    service: "lite-plus-agent".into(),
                    plist_label: String::new(),
                    user: false,
                },
            })
        },
        Duration::from_millis(50),
    );
    assert!(bad_res.is_err());
    assert!(bad_ctrl.installed.lock().unwrap().is_none());

    // seed_remote_control_state & unit helpers
    let sd1 = tempfile::tempdir().unwrap();
    seed_remote_control_state(sd1.path(), &[&["--disable-web-ssh=true".into()]]).unwrap();
    assert_eq!(
        remotecontrol::read(&sd1.path().join(remotecontrol::STATE_FILE_NAME)).unwrap(),
        Some(false)
    );
    let sd2 = tempfile::tempdir().unwrap();
    seed_remote_control_state(sd2.path(), &[&["--enable-remote-control=false".into()]]).unwrap();
    assert!(!sd2.path().join(remotecontrol::STATE_FILE_NAME).exists());

    // NSSM UTF-16LE + plain decoding
    assert_eq!(decode_nssm_output(b"-e example.com\r\n"), "-e example.com");
    let u16_bytes: Vec<u8> = "-e panel.example.com -t token"
        .encode_utf16()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    assert_eq!(
        decode_nssm_output(&u16_bytes),
        "-e panel.example.com -t token"
    );

    assert_eq!(
        service_from_cgroup("0::/system.slice/komari-agent.service\n"),
        "komari-agent"
    );
    assert_eq!(
        with_disable_thp(&["GODEBUG=madvdontneed=1".into()]),
        vec!["GODEBUG=madvdontneed=1,disablethp=1".to_string()]
    );
    assert_eq!(quote_unit_arg("hello world"), "\"hello world\"");
    let unit = systemd_unit(&Spec {
        name: "lite-plus-agent".into(),
        binary: "/opt/lite-plus-agent/Lite-Plus-agent".into(),
        args: vec!["-e".into(), "https://panel.example".into()],
        work_dir: "/opt/lite-plus-agent".into(),
        ..Default::default()
    });
    assert!(unit.contains("After=network.target lite-plus-firewall.service ssh.service sshd.service"));
    assert!(unit.contains("Environment=GODEBUG=disablethp=1"));
    let plist = launchd_plist(
        "com.liteplus.lite-plus-agent",
        &Spec {
            name: "lite-plus-agent".into(),
            binary: "/usr/local/lite-plus-agent/Lite-Plus-agent".into(),
            work_dir: "/usr/local/lite-plus-agent".into(),
            ..Default::default()
        },
        true,
    );
    assert!(plist.contains("<string>com.liteplus.lite-plus-agent</string>"));
    assert_eq!(
        first_command_token(r#""C:\Program Files\Lite\nssm.exe" start lite-agent"#),
        r"C:\Program Files\Lite\nssm.exe"
    );
    assert!(looks_like_nssm(r#""C:\Program Files\Lite\nssm.exe""#));
    assert!(!binary_path_runs_executable(
        r#""C:\Program Files\Lite\nssm.exe""#,
        r"C:\Program Files\Lite\Lite-agent.exe"
    ));
}

#[tokio::test]
async fn test_b5_audit_fixes_windows_verbatim_paths_symlink_container_and_pagination() {
    use std::sync::Arc;
    use lite_plus_agent::relocate::execpath::paths_refer_to_same_executable;
    use lite_plus_agent::relocate::layout::{
        looks_like_existing_install_with, looks_like_prior_host_install_with, on_modern_layout,
        strip_windows_verbatim_prefix,
    };
    use lite_plus_agent::update::{
        list_github_releases_from, resolve_update_executable_path, should_skip_container_update,
    };

    // B5-01: strip Windows verbatim prefixes (\\?\ and \\?\UNC\) and verify relocate detection
    assert_eq!(
        strip_windows_verbatim_prefix(r"\\?\C:\Program Files\Lite\Lite-agent.exe"),
        r"C:\Program Files\Lite\Lite-agent.exe"
    );
    assert_eq!(
        strip_windows_verbatim_prefix(r"\\?\UNC\filesrv\share\Lite\Lite-agent.exe"),
        r"\\filesrv\share\Lite\Lite-agent.exe"
    );
    let win_plan = detect_plan(
        "windows",
        r"\\?\C:\Program Files\Lite\Lite-agent.exe",
        "",
        r"C:\Program Files",
    )
    .expect("verbatim Windows legacy path must detect relocation plan");
    assert_eq!(win_plan.from.dir, r"C:\Program Files\Lite");
    assert_eq!(win_plan.to.dir, r"C:\Program Files\Lite-Plus");
    assert!(on_modern_layout(
        "windows",
        r"\\?\C:\Program Files\Lite-Plus\Lite-Plus-agent.exe",
        "",
        r"C:\Program Files",
    ));
    assert!(paths_refer_to_same_executable(
        r"\\?\C:\Program Files\Lite\Lite-agent.exe",
        r"C:\Program Files\Lite\Lite-agent.exe",
    ));

    // B5-08: cross-OS upgrade detection uses dir_of_for_os instead of host Path::parent()
    assert!(looks_like_prior_host_install_with(
        "windows",
        r"\\?\C:\Program Files\Lite\Lite-agent.exe",
        "",
        r"C:\Program Files",
        |_| false,
    ));
    assert!(looks_like_existing_install_with(
        "windows",
        r"\\?\C:\Program Files\Lite-Plus\Lite-Plus-agent.exe",
        "",
        r"C:\Program Files",
        |_| false,
    ));

    // B5-03: container check skips only Snapshot track, never Stable track
    assert!(!should_skip_container_update(BuildTrack::Stable, true));
    assert!(should_skip_container_update(BuildTrack::Snapshot, true));
    assert!(!should_skip_container_update(BuildTrack::Snapshot, false));

    // B5-04: resolve executable path (regular file cross-platform + symlink on Unix)
    let dir = std::env::temp_dir().join(format!(
        "lite-plus-b5-update-symlink-{}",
        rand::random::<u64>()
    ));
    let real_dir = dir.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let real_exe = real_dir.join("Lite-Plus-agent");
    fs::write(&real_exe, b"old-real-bin").unwrap();
    let regular_resolved = resolve_update_executable_path(&real_exe).expect("resolve regular exe");
    assert_eq!(regular_resolved, real_exe);
    #[cfg(unix)]
    {
        let link_dir = dir.join("bin");
        fs::create_dir_all(&link_dir).unwrap();
        let link_exe = link_dir.join("Lite-Plus-agent");
        std::os::unix::fs::symlink(&real_exe, &link_exe).unwrap();
        let resolved = resolve_update_executable_path(&link_exe).expect("resolve symlink");
        assert_eq!(resolved, fs::canonicalize(&real_exe).unwrap());
    }
    let _ = fs::remove_dir_all(&dir);

    // B5-10: list_github_releases_from paginates beyond 20 pages and URL-escapes owner/repo
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_paths_srv = seen_paths.clone();

    let srv = tokio::spawn(async move {
        for _ in 0..22 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
            seen_paths_srv.lock().unwrap().push(path.clone());
            let page: usize = path
                .split("&page=")
                .nth(1)
                .and_then(|s| s.split('&').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
            let count = if page <= 21 { 100 } else { 3 };
            let batch: Vec<GithubRelease> = (0..count)
                .map(|i| GithubRelease {
                    tag_name: format!("v0.2.{}.{}", page, i),
                    ..Default::default()
                })
                .collect();
            let body = serde_json::to_vec(&batch).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(&body).await;
            let _ = sock.shutdown().await;
        }
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let releases = list_github_releases_from(
        &client,
        &format!("http://{addr}"),
        "my org/my repo",
        None,
    )
    .await
    .expect("paginated releases");
    let _ = srv.await;
    assert_eq!(releases.len(), 2103);
    let paths = seen_paths.lock().unwrap();
    assert_eq!(paths.len(), 22);
    assert_eq!(
        paths[0],
        "/repos/my%20org/my%20repo/releases?per_page=100&page=1"
    );
    assert_eq!(
        paths[21],
        "/repos/my%20org/my%20repo/releases?per_page=100&page=22"
    );
}
