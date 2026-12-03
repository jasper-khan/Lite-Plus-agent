use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::thread;

use chrono::{FixedOffset, TimeZone, Utc};
use http::HeaderMap;
use serde_json::{Map, Value};

use lite_plus_agent::cmd::flags;
use lite_plus_agent::dnsresolver;
use lite_plus_agent::protocol::v2;
use lite_plus_agent::remotecontrol;
use lite_plus_agent::requestheaders;
use lite_plus_agent::runtimeconfig;
use lite_plus_agent::utils;

#[test]
fn test_build_basic_info_payload_reports_only_runtime_safe_config() {
    let mut info = Map::new();
    info.insert("version".to_string(), Value::from("2.2.0.0"));
    let payload = v2::build_basic_info_payload(
        info,
        v2::ConfigParams {
            month_rotate: Some(10),
            interval: Some(15.0),
            include_nics: Some("eth0".into()),
            exclude_nics: Some("lo".into()),
            include_mountpoints: Some("/;/data".into()),
            memory_include_cache: Some(true),
            enable_gpu: Some(true),
            ..Default::default()
        },
        None,
        utils::go_os(),
    );

    let req: v2::Request = serde_json::from_slice(&payload).unwrap();
    let params: v2::BasicInfoParams = v2::bind_params(req.params.as_ref().unwrap()).unwrap();
    assert!(params.config_state.is_some());
    assert!(!params.platform.is_empty());

    let encoded = String::from_utf8(payload).unwrap();
    for forbidden in [
        "disable_web_ssh",
        "allow_control_node_remote",
        "disable_auto_update",
        "ignore_unsafe_cert",
        "get_ip_addr_from_nic",
        "ghproxy",
        "dir",
        "service_name",
    ] {
        assert!(!encoded.contains(forbidden), "forbidden field {forbidden}: {encoded}");
    }
}

#[test]
fn test_basic_info_config_state_is_ignored_by_legacy_decoder_and_carries_result() {
    let mut info = Map::new();
    info.insert("version".to_string(), Value::from("2.2.0.1"));
    let result = v2::ConfigResultParams {
        revision: 9,
        event_id: "event-9".into(),
        status: "failed".into(),
        error: "bad interface".into(),
    };
    let payload = v2::build_basic_info_payload(
        info,
        v2::ConfigParams {
            revision: 8,
            interval: Some(8.0),
            ..Default::default()
        },
        Some(result.clone()),
        utils::go_os(),
    );
    let req: v2::Request = serde_json::from_slice(&payload).unwrap();
    let params: v2::BasicInfoParams = v2::bind_params(req.params.as_ref().unwrap()).unwrap();
    assert_eq!(params.config_result.as_ref(), Some(&result));
    assert_eq!(params.config_state.as_ref().unwrap().revision, 8);
    assert_eq!(params.info["version"], "2.2.0.1");
}

#[test]
fn test_ping_result_payload_is_readable_by_legacy_integer_field() {
    let finished = Utc.with_ymd_and_hms(2026, 10, 9, 0, 0, 0).unwrap();
    let cases = [
        (17.36_f64, 17_i64, 17.36_f64),
        (17.5, 18, 17.5),
        (17.0, 17, 17.0),
        (0.4, 0, 0.4),
        (-1.0, -1, -1.0),
        (f64::NAN, -1, -1.0),
        (f64::INFINITY, -1, -1.0),
    ];
    for (value, want_whole, want_precise) in cases {
        let req = v2::build_ping_result_payload(7, "icmp", value, finished);
        let encoded = serde_json::to_vec(&req).unwrap();
        let parsed: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(parsed["params"]["value"].as_i64(), Some(want_whole));
        assert_eq!(parsed["params"]["value_ms"].as_f64(), Some(want_precise));
        assert_eq!(parsed["params"]["finished_at"], "2026-10-09T00:00:00Z");
    }
}

#[test]
fn test_route_result_payload_reachability() {
    let finished = Utc.timestamp_opt(0, 0).unwrap();
    let task = v2::RouteParams {
        task_id: 3,
        protocol: "icmp".into(),
        target: "example.com".into(),
        ip_version: 4,
        max_hops: 30,
    };
    let with_reach = v2::build_route_result_payload(&task, &[], "", finished, "1.1.1.1", true);
    let text = serde_json::to_string(&with_reach).unwrap();
    assert!(text.contains(r#""resolved_target_ip":"1.1.1.1""#));
    assert!(text.contains(r#""target_reached":true"#));

    let without_reach = v2::build_route_result_payload(&task, &[], "", finished, "", false);
    let text2 = serde_json::to_string(&without_reach).unwrap();
    assert!(!text2.contains("resolved_target_ip"));
    assert!(!text2.contains("target_reached"));
}

#[test]
fn test_unify_paired_policy_copies_one_sided_switch() {
    let mut intent = v2::FirewallIntent {
        default_deny4: true,
        block_ping6: true,
        ..Default::default()
    };
    v2::unify_paired_policy(&mut intent);
    assert!(intent.default_deny4 && intent.default_deny6 && intent.block_ping4 && intent.block_ping6);

    let mut off = v2::FirewallIntent::default();
    v2::unify_paired_policy(&mut off);
    assert!(!off.default_deny4 && !off.default_deny6 && !off.block_ping4 && !off.block_ping6);
}

#[test]
fn test_protection_ip_expiry_and_ssh_sources() {
    assert_eq!(v2::normalize_protection_ip("203.0.113.1").as_deref(), Some("203.0.113.1"));
    assert_eq!(v2::normalize_protection_ip("2001:db8::1").as_deref(), Some("2001:db8::1"));
    assert_eq!(v2::normalize_protection_ip("::ffff:192.0.2.1").as_deref(), Some("192.0.2.1"));
    assert!(v2::normalize_protection_ip("not-an-ip").is_none());
    assert_eq!(v2::protection_ip_family("192.0.2.1"), "v4");
    assert_eq!(v2::protection_ip_family("2001:db8::2"), "v6");
    assert!(v2::valid_protection_log_format(v2::PROTECTION_LOG_SSHD));
    assert!(!v2::valid_protection_log_format("regex"));
    assert!(v2::is_protection_journal_path("journal:sshd"));
    assert!(!v2::is_protection_journal_path("/var/log/auth.log"));

    assert_eq!(v2::normalize_protection_ban_sec(0), v2::PROTECTION_DEFAULT_BAN_SEC);
    assert_eq!(v2::normalize_protection_ban_sec(-8), v2::PROTECTION_BAN_PERMANENT_SEC);
    assert_eq!(v2::normalize_protection_ban_sec(120), 120);
    let now = Utc.with_ymd_and_hms(2026, 11, 12, 8, 0, 0).unwrap();
    assert!(v2::protection_ban_never(v2::protection_ban_expiry(
        Some(now),
        v2::PROTECTION_BAN_PERMANENT_SEC
    )));
    assert_eq!(
        v2::protection_ban_expiry(Some(now), 600),
        now + chrono::Duration::seconds(600)
    );

    let sshd = v2::ProtectionLogSource {
        id: "s1".into(),
        format: v2::PROTECTION_LOG_SSHD.into(),
        path: v2::PROTECTION_JOURNAL_SSHD.into(),
        bind_port: "12560".into(),
        ..Default::default()
    };
    let ok_cfg = v2::ProtectionConfig {
        sources: vec![sshd.clone()],
        policies: vec![v2::ProtectionPolicy {
            id: "p1".into(),
            protocol: "tcp".into(),
            port: "12560".into(),
            source_id: "s1".into(),
            request_window_sec: 60,
            request_threshold: 3,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(v2::check_protection_ssh_sources(&ok_cfg).is_ok());

    let mut dup = ok_cfg.clone();
    dup.sources.push(v2::ProtectionLogSource {
        id: "s2".into(),
        format: v2::PROTECTION_LOG_SSHD.into(),
        path: "/var/log/auth.log".into(),
        bind_port: "12560".into(),
        ..Default::default()
    });
    assert!(v2::check_protection_ssh_sources(&dup).is_err());

    let mut mismatch = ok_cfg.clone();
    mismatch.policies[0].port = "22".into();
    assert!(v2::check_protection_ssh_sources(&mismatch).is_err());

    let auto_bad = v2::ProtectionConfig {
        sources: vec![sshd.clone()],
        policies: vec![v2::ProtectionPolicy {
            id: "p1".into(),
            protocol: "tcp".into(),
            port: "22".into(),
            request_window_sec: 60,
            request_threshold: 3,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(v2::check_protection_ssh_sources(&auto_bad).is_err());

    let nginx = v2::ProtectionLogSource {
        id: "n1".into(),
        format: v2::PROTECTION_LOG_NGINX_COMBINED.into(),
        path: "/var/log/nginx/access.log".into(),
        bind_protocol: "tcp".into(),
        bind_port: "443".into(),
        ..Default::default()
    };
    let mixed_http = v2::ProtectionConfig {
        sources: vec![sshd.clone(), nginx],
        policies: vec![v2::ProtectionPolicy {
            id: "p1".into(),
            protocol: "tcp".into(),
            port: "443".into(),
            request_window_sec: 60,
            request_threshold: 20,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(v2::check_protection_ssh_sources(&mixed_http).is_ok());

    let empty_caddy = v2::ProtectionLogSource {
        id: "c1".into(),
        format: v2::PROTECTION_LOG_CADDY_JSON.into(),
        path: "/var/log/caddy/access.log".into(),
        ..Default::default()
    };
    let mixed_empty = v2::ProtectionConfig {
        sources: vec![sshd, empty_caddy],
        policies: vec![v2::ProtectionPolicy {
            id: "p1".into(),
            protocol: "tcp".into(),
            port: "22".into(),
            request_window_sec: 60,
            request_threshold: 3,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(v2::check_protection_ssh_sources(&mixed_empty).is_err());
}

#[test]
fn test_utils_reset_instants_and_idna() {
    let plus8 = FixedOffset::east_opt(8 * 3600).unwrap();

    // Beijing local midnight.
    let now = plus8.with_ymd_and_hms(2026, 9, 15, 10, 0, 0).unwrap().with_timezone(&Utc);
    let want = plus8.with_ymd_and_hms(2026, 9, 15, 0, 0, 0).unwrap().with_timezone(&Utc);
    assert_eq!(utils::get_last_reset_date(15, now), want);

    // Explicit timezone & clock.
    let before = Utc.with_ymd_and_hms(2026, 9, 15, 12, 38, 11).unwrap();
    assert_eq!(
        utils::get_last_reset_instant(15, "12:38:12", "UTC", before),
        Utc.with_ymd_and_hms(2026, 8, 15, 12, 38, 12).unwrap()
    );
    let at = Utc.with_ymd_and_hms(2026, 9, 15, 12, 38, 12).unwrap();
    assert_eq!(
        utils::get_last_reset_instant(15, "12:38:12", "UTC", at),
        Utc.with_ymd_and_hms(2026, 9, 15, 12, 38, 12).unwrap()
    );

    // Empty matches Beijing midnight.
    let b_before = Utc.with_ymd_and_hms(2026, 7, 31, 15, 59, 0).unwrap();
    assert_eq!(
        utils::get_last_reset_instant(1, "", "", b_before),
        plus8.with_ymd_and_hms(2026, 7, 1, 0, 0, 0).unwrap().with_timezone(&Utc)
    );
    let b_at = Utc.with_ymd_and_hms(2026, 7, 31, 16, 0, 0).unwrap();
    assert_eq!(
        utils::get_last_reset_instant(1, "", "", b_at),
        plus8.with_ymd_and_hms(2026, 8, 1, 0, 0, 0).unwrap().with_timezone(&Utc)
    );

    // Clamps February 31 -> Feb 28.
    let mar1 = plus8.with_ymd_and_hms(2026, 3, 1, 0, 0, 0).unwrap().with_timezone(&Utc);
    assert_eq!(
        utils::get_last_reset_instant(31, "00:00:00", utils::DEFAULT_RESET_TIMEZONE, mar1),
        plus8.with_ymd_and_hms(2026, 2, 28, 0, 0, 0).unwrap().with_timezone(&Utc)
    );

    // IDNA conversion.
    assert_eq!(
        utils::convert_idn_to_ascii("https://中文.com").unwrap(),
        "https://xn--fiq228c.com"
    );
    assert_eq!(
        utils::convert_idn_to_ascii("https://中文域名.com").unwrap(),
        "https://xn--fiq06l2rdsvs.com"
    );
    assert_eq!(
        utils::convert_idn_to_ascii("ws://中文域名.com:8443/api/clients/v2/rpc").unwrap(),
        "ws://xn--fiq06l2rdsvs.com:8443/api/clients/v2/rpc"
    );
    assert_eq!(
        utils::convert_idn_to_ascii("ws://[::1]:8080/api/clients/v2/rpc").unwrap(),
        "ws://[::1]:8080/api/clients/v2/rpc"
    );
}

#[test]
fn test_requestheaders_and_remotecontrol_state_and_runtimeconfig() {
    let mut headers = HeaderMap::new();
    requestheaders::apply_agent_authentication(&mut headers, "agent-token", "access-id", "access-secret");
    assert_eq!(headers.get("Authorization").unwrap(), "Bearer agent-token");
    assert_eq!(headers.get("CF-Access-Client-Id").unwrap(), "access-id");
    assert_eq!(headers.get("CF-Access-Client-Secret").unwrap(), "access-secret");

    for (id, sec) in [("", ""), ("access-id", ""), ("", "access-secret")] {
        let mut h = HeaderMap::new();
        requestheaders::apply_cloudflare_access(&mut h, id, sec);
        assert!(h.get("CF-Access-Client-Id").is_none());
        assert!(h.get("CF-Access-Client-Secret").is_none());
    }

    // Remote control state round trip.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join(remotecontrol::STATE_FILE_NAME);
    assert_eq!(remotecontrol::read(&p).unwrap(), None);
    std::fs::write(&p, b"{}").unwrap();
    assert_eq!(remotecontrol::read(&p).unwrap(), None);
    remotecontrol::write_atomic(&p, true).unwrap();
    assert_eq!(remotecontrol::read(&p).unwrap(), Some(true));
    remotecontrol::write_atomic(&p, false).unwrap();
    assert_eq!(remotecontrol::read(&p).unwrap(), Some(false));
    std::fs::write(&p, b"not-json").unwrap();
    assert!(remotecontrol::read(&p).is_err());

    // Concurrent runtimeconfig snapshot/set.
    let prev = runtimeconfig::snapshot();
    runtimeconfig::initialize(runtimeconfig::State {
        interval: runtimeconfig::DEFAULT_REPORT_INTERVAL,
        ..Default::default()
    });
    let mut handles = Vec::new();
    for worker in 0..8 {
        handles.push(thread::spawn(move || {
            for i in 0..500 {
                let mut st = runtimeconfig::snapshot();
                st.interval = (1 + (worker + i) % 30) as f64;
                runtimeconfig::set(st);
                let _ = runtimeconfig::snapshot();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(runtimeconfig::snapshot().interval >= 1.0);
    runtimeconfig::initialize(prev);

    // DNS normalization & IP sorting + UDP probe parsing.
    assert_eq!(dnsresolver::normalize_dns_server("8.8.8.8"), "8.8.8.8:53");
    assert_eq!(dnsresolver::normalize_dns_server("2606:4700:4700::1111"), "[2606:4700:4700::1111]:53");
    assert_eq!(dnsresolver::normalize_dns_server("[2606:4700:4700::1111]:5353"), "[2606:4700:4700::1111]:5353");

    let mut ips = vec![
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    dnsresolver::sort_ips_by_preference(&mut ips, "4");
    assert!(ips[0].is_ipv4());
    dnsresolver::sort_ips_by_preference(&mut ips, "6");
    assert!(ips[0].is_ipv6());

    assert_eq!(flags::parse_udp_probe_addr("").unwrap(), "");
    assert_eq!(flags::parse_udp_probe_addr(" 127.0.0.1:3478 ").unwrap(), "127.0.0.1:3478");
    assert_eq!(flags::parse_udp_probe_addr("[::1]:9").unwrap(), "[::1]:9");
    assert!(flags::parse_udp_probe_addr("no-port").is_err());
    assert!(flags::parse_udp_probe_addr(":3478").is_err());
    assert!(flags::parse_udp_probe_addr("127.0.0.1:0").is_err());

    // Go nil slices/maps serialized as JSON null must deserialize cleanly.
    let ev_res: v2::EventResult =
        serde_json::from_str(r#"{"status":"success","events":null}"#).unwrap();
    assert!(ev_res.events.is_empty());
    let fw_intent: v2::FirewallIntent =
        serde_json::from_str(r#"{"revision":1,"omit_keep":null,"rules":null}"#).unwrap();
    assert!(fw_intent.rules.is_empty() && fw_intent.omit_keep.is_empty());
    let fw_adopt: v2::FirewallAdoptParams =
        serde_json::from_str(r#"{"request_id":"r1","keys":null}"#).unwrap();
    assert!(fw_adopt.keys.is_empty());
    let prot_cfg: v2::ProtectionConfig = serde_json::from_str(
        r#"{"revision":2,"whitelist":null,"sources":null,"policies":null,"counter_reset_at":null}"#,
    )
    .unwrap();
    assert!(prot_cfg.whitelist.is_empty() && prot_cfg.counter_reset_at.is_empty());

    // Non-finite and Duration-overflowing runtimeconfig intervals fall back to default (F-03).
    let prev_rc = runtimeconfig::snapshot();
    for bad_interval in [f64::INFINITY, f64::NAN, 1e20, f64::MAX] {
        runtimeconfig::initialize(runtimeconfig::State {
            interval: bad_interval,
            ..Default::default()
        });
        assert_eq!(
            runtimeconfig::report_interval(),
            runtimeconfig::DEFAULT_REPORT_INTERVAL,
            "initialize bad_interval={bad_interval}"
        );
        runtimeconfig::set(runtimeconfig::State {
            interval: bad_interval,
            ..Default::default()
        });
        assert_eq!(
            runtimeconfig::report_interval(),
            runtimeconfig::DEFAULT_REPORT_INTERVAL,
            "set bad_interval={bad_interval}"
        );
    }
    runtimeconfig::initialize(prev_rc);

    // NO_PROXY IPv6, CIDR, host:port matching (F-04), and Proxy-Authorization header.
    assert!(dnsresolver::host_matches_no_proxy("[::1]", "::1,10.0.0.0/8"));
    assert!(dnsresolver::host_matches_no_proxy("10.2.3.4", "10.0.0.0/8"));
    assert!(!dnsresolver::host_matches_no_proxy("11.2.3.4", "10.0.0.0/8"));
    assert!(dnsresolver::host_matches_no_proxy("fd12::1", "fd00::/8"));
    assert!(dnsresolver::host_port_matches_no_proxy(
        "panel.example",
        Some(8080),
        "panel.example:8080"
    ));
    assert!(!dnsresolver::host_port_matches_no_proxy(
        "panel.example",
        Some(443),
        "panel.example:8080"
    ));
    assert!(dnsresolver::host_port_matches_no_proxy(
        "[::1]",
        Some(8080),
        "[::1]:8080"
    ));
    assert!(!dnsresolver::host_port_matches_no_proxy(
        "[::1]",
        Some(443),
        "[::1]:8080"
    ));
    let proxy = url::Url::parse("http://alice:p%40ss@proxy.local:8080").unwrap();
    let connect_req = dnsresolver::build_proxy_connect_request("panel.example:443", &proxy);
    assert!(connect_req.contains("Proxy-Authorization: Basic YWxpY2U6cEBzcw==\r\n"));

    // relocate::layout parent-dir & root normalization (F-06).
    assert!(lite_plus_agent::relocate::layout::same_dir(
        "/opt/komari/sub/..",
        "/opt/komari",
        "linux"
    ));
    assert!(lite_plus_agent::relocate::layout::same_dir(
        ".",
        ".",
        "linux"
    ));
    assert!(lite_plus_agent::relocate::layout::same_dir(
        r"C:\",
        r"C:\",
        "windows"
    ));
    assert!(lite_plus_agent::relocate::layout::same_dir(
        r"C:\foo\..",
        r"C:\",
        "windows"
    ));
    assert!(!lite_plus_agent::relocate::layout::same_dir(
        r"C:\",
        "C:",
        "windows"
    ));

    let _ = Arc::new(());
}
