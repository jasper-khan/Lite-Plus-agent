use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use chrono::{TimeZone, Utc};
use serde_json::json;
use tokio::net::TcpListener;

use lite_plus_agent::cmd::flags::{self, Config};
use lite_plus_agent::firewall::boot::{firewall_boot_script, firewall_boot_unit, owned_iptables_restore};
use lite_plus_agent::firewall::engine::{
    adopt_with_backend, apply_with_backend, load_persist, stacks_from_ips, Backend,
};
use lite_plus_agent::firewall::install::nftables_install_plan;
use lite_plus_agent::firewall::keep::{
    filter_omitted_keep, intent_wants_marked_allows, keep_port, port_spec_ok, rule_id_ok,
    rule_safe, source_fits_stack, source_ok,
};
use lite_plus_agent::firewall::linux::{
    iptables_args, nft_rule, nft_table_script, ufw_args, ufw_drop_all,
};
use lite_plus_agent::firewall::nft::{
    iptables_filter_owned_by_host, nft_attach_live, nft_jump_handles, nft_quoted_tokens,
    parse_nft_input_hooks, plus_rules_stale_decision,
};
use lite_plus_agent::firewall::parse::{
    cap_effective_has_net_admin, parse_firewalld_host_dump, parse_firewalld_ports,
    parse_firewalld_service, parse_iptables_save, parse_nft_ruleset, parse_ufw_app_info,
    parse_ufw_status_apps, parse_windows_rules, ufw_conf_enabled,
};
use lite_plus_agent::firewall::protection::{
    ack_protection_reports, apply_protection_config, apply_protection_group_snapshot,
    parse_nft_duration, parse_nft_set_timeouts, parse_protection_counters, peek_protection_reports,
    protection_ban, protection_preview_path_allowed, protection_unban, timeout_needs_update,
    PersistedProtection,
};
use lite_plus_agent::firewall::protection_linux::{
    protection_base_script, protection_dest_match, sanitize_nft_name,
};
use lite_plus_agent::firewall::protection_log::{
    enqueue_protection_report, handle_log_line, live_protection_sources, protection_event_id,
    source_binds,
};
use lite_plus_agent::firewall::ssh::{
    comment_ssh_port_lines, parse_ssh_config_includes, parse_ssh_config_ports,
    parse_ssh_listen_ports, pick_detected_ssh_port, rewrite_ssh_config_port,
    ssh_config_includes_dropins,
};
use lite_plus_agent::firewall::watchdog::{dial_control_host, endpoint_host_port_from, ip_literal};
use lite_plus_agent::firewall::windows::{normalize_windows_policy, parse_windows_policy_line};
use lite_plus_agent::protection::{
    detect_sshd_log_path_with, is_skip, normalize_path, open_at_end, parse_line, parse_line_at,
    path_matches, read_bounded_stream_lines, trim_journal_lines, Counter, Cursor, Session,
};
use lite_plus_agent::protocol::v2::{
    self, FirewallHole, FirewallIntent, FirewallResultParams, FirewallRule, ProtectionBanReason,
    ProtectionConfig, ProtectionGroupSnapshot, ProtectionLogSource, ProtectionPolicy,
    ProtectionReportParams, ProtectionRevoke, ProtectionUnbanParams, FIREWALL_ACTION_ALLOW,
    FIREWALL_ACTION_DENY, FIREWALL_BACKEND_NFT, FIREWALL_BACKEND_UFW, FIREWALL_PROTO_TCP,
    FIREWALL_STACK_V4, FIREWALL_STACK_V6, FIREWALL_STATUS_ERROR, FIREWALL_STATUS_OK,
    FIREWALL_STATUS_ROLLED_BACK, PROTECTION_DEPLOY_DIRECT, PROTECTION_LOG_CADDY_JSON,
    PROTECTION_LOG_NGINX_COMBINED, PROTECTION_LOG_NGINX_JSON, PROTECTION_LOG_SSHD,
    PROTECTION_MODE_OBSERVE, PROTECTION_STATUS_OK,
};
use lite_plus_agent::server::websocket::{process_v2_event, reset_seen_events_for_test};

#[test]
fn test_protection_counter_parsers_and_path_rules() {
    // Sliding window counter
    let c = Counter::new(2);
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    assert_eq!(c.add("1.1.1.1|p1", t0, Duration::from_secs(60)), 1);
    assert_eq!(
        c.add("1.1.1.1|p1", t0 + Duration::from_secs(10), Duration::from_secs(60)),
        2
    );
    assert_eq!(c.add("2.2.2.2|p1", t0, Duration::from_secs(60)), 1);
    // At capacity (2 keys) -> new key denied until expired
    assert_eq!(c.add("3.3.3.3|p1", t0 + Duration::from_secs(5), Duration::from_secs(60)), 0);
    // After window expiry -> evicts old keys and admits new key
    assert_eq!(c.add("3.3.3.3|p1", t0 + Duration::from_secs(70), Duration::from_secs(60)), 1);
    c.reset_prefix("3.3.3.3|");
    assert_eq!(c.add("3.3.3.3|p1", t0 + Duration::from_secs(71), Duration::from_secs(60)), 1);

    // Path normalization and matching
    assert_eq!(normalize_path("/wp-login.php?foo=1#bar").unwrap(), "/wp-login.php");
    assert_eq!(normalize_path("/%2eenv").unwrap(), "/.env");
    assert!(normalize_path("/bad%zz").is_err());
    assert!(path_matches("/admin/users", &["/admin/".into()]));
    assert!(path_matches("/admin", &["/admin/".into()]));
    assert!(!path_matches("/administrator", &["/admin/".into()]));
    assert!(path_matches("/.env", &["/.env".into()]));

    // SSHD log path detection
    assert_eq!(
        detect_sshd_log_path_with(|p| p == "/var/log/secure", true),
        "/var/log/secure"
    );
    assert_eq!(
        detect_sshd_log_path_with(|_| false, true),
        v2::PROTECTION_JOURNAL_SSHD
    );
    assert_eq!(detect_sshd_log_path_with(|_| false, false), "");

    // Caddy JSON (with client_ip moving remote_ip -> peer_addr)
    let caddy = r#"{"ts":1700000000.5,"status":404,"request":{"remote_ip":"10.0.0.1","client_ip":"203.0.113.5","method":"GET","uri":"/.env?x=1","proto":"HTTP/2.0","host":"example.com"}}"#;
    let rec = parse_line(PROTECTION_LOG_CADDY_JSON, caddy).unwrap();
    assert_eq!(rec.ip, "203.0.113.5");
    assert_eq!(rec.peer_addr, "10.0.0.1");
    assert_eq!(rec.path, "/.env");
    assert_eq!(rec.status, 404);
    assert_eq!(rec.transport, "tcp");

    // Nginx combined (IPv6 bracketed + escaped quote)
    let nginx = r#"[2001:db8::7] - - [14/Nov/2026:12:00:00 +0000] "GET /wp-admin/login.php HTTP/3" 403 123 "-" "ua""#;
    let rec = parse_line(PROTECTION_LOG_NGINX_COMBINED, nginx).unwrap();
    assert_eq!(rec.ip, "2001:db8::7");
    assert_eq!(rec.path, "/wp-admin/login.php");
    assert_eq!(rec.status, 403);
    assert_eq!(rec.transport, "udp");

    // Nginx JSON
    let nginx_json = r#"{"ts":"2026-11-14T12:00:00Z","remote_addr":"198.51.100.8","server_addr":"192.0.2.1","server_port":"443","host":"app.example","method":"POST","uri":"/login","protocol":"HTTP/1.1","status":"401"}"#;
    let rec = parse_line(PROTECTION_LOG_NGINX_JSON, nginx_json).unwrap();
    assert_eq!(rec.ip, "198.51.100.8");
    assert_eq!(rec.dest_addr, "192.0.2.1");
    assert_eq!(rec.server_port, 443);
    assert_eq!(rec.status, 401);

    // SSHD ISO + BSD + skip non-auth
    let now = Utc.with_ymd_and_hms(2026, 11, 14, 12, 0, 0).unwrap();
    let ssh_iso = "2026-11-14T11:59:58+00:00 host1 sshd[1234]: Failed password for invalid user admin from 203.0.113.42 port 50000 ssh2";
    let rec = parse_line_at(PROTECTION_LOG_SSHD, ssh_iso, now).unwrap();
    assert_eq!(rec.ip, "203.0.113.42");
    assert_eq!(rec.method, "password");
    assert_eq!(rec.path, "admin");
    assert_eq!(rec.transport, "tcp");

    let ssh_bsd = "<38>Nov 14 11:59:59 host1 sshd-session[99]: Failed keyboard-interactive/pam for root from 2001:db8::99 port 22";
    let rec = parse_line_at(PROTECTION_LOG_SSHD, ssh_bsd, now).unwrap();
    assert_eq!(rec.ip, "2001:db8::99");
    assert_eq!(rec.method, "keyboard-interactive");
    assert_eq!(rec.path, "root");

    let non_auth = "2026-11-14T11:59:58+00:00 host1 sshd[1234]: Accepted publickey for root from 203.0.113.42 port 50000 ssh2";
    assert!(is_skip(&parse_line_at(PROTECTION_LOG_SSHD, non_auth, now).unwrap_err()));

    // Bounded stream reader & trim_journal_lines
    let stream_data = format!("short1\n{}\nshort2\n", "x".repeat(200));
    let mut got_lines = Vec::new();
    let mut skipped = 0usize;
    read_bounded_stream_lines(
        stream_data.as_bytes(),
        64,
        |l| got_lines.push(l),
        || skipped += 1,
    )
    .unwrap();
    assert_eq!(got_lines, vec!["short1", "short2"]);
    assert_eq!(skipped, 1);
    assert_eq!(trim_journal_lines("a\n\nb\nc\n", 2), vec!["b", "c"]);
}

#[test]
fn test_protection_tailer_incremental_truncation_and_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("access.log");
    let log_s = log_path.to_string_lossy().into_owned();
    fs::write(&log_path, "old-line\n").unwrap();

    let cur = open_at_end(&log_s).unwrap();
    let mut session = Session::new(&log_s, cur);

    // Append complete + partial line
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(b"line1\npart").unwrap();
    }
    let (lines, cur1, _, err) = session.read();
    assert!(err.is_none());
    assert_eq!(lines, vec!["line1"]);

    // Finish partial line
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(b"ial2\n").unwrap();
    }
    let (lines, _, _, err) = session.read();
    assert!(err.is_none());
    assert_eq!(lines, vec!["partial2"]);

    // Truncate file -> offset resets to 0
    fs::write(&log_path, "after-trunc\n").unwrap();
    let (lines, _, _, err) = session.read();
    assert!(err.is_none());
    assert_eq!(lines, vec!["after-trunc"]);
    let _ = cur1;

    // On Unix, test inode-aware log rotation draining old file + reading new file
    #[cfg(unix)]
    {
        let rotated = dir.path().join("access.log.1");
        {
            let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            f.write_all(b"tail-of-old\n").unwrap();
        }
        fs::rename(&log_path, &rotated).unwrap();
        fs::write(&log_path, "first-of-new\n").unwrap();
        let (lines, _, _, err) = session.read();
        assert!(err.is_none());
        assert_eq!(lines, vec!["tail-of-old", "first-of-new"]);
    }
    session.close();
    let _ = Cursor::default();
}

#[test]
fn test_firewall_parsers_nft_ssh_keep_boot_and_install_plan() {
    // iptables-save with custom chain + docker complex skip + comments
    let ipt_raw = "\
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp --dport 80 -m comment --comment \"web http\" -j ACCEPT
-A INPUT -p tcp -s 10.0.0.1 --dport 8000:8080 -j DROP
-A INPUT -j CUSTOM_IN
-A INPUT -i docker0 -j ACCEPT
-A INPUT -j LITE_PLUS
-A CUSTOM_IN -p udp --dport 53 -j ACCEPT
COMMIT
";
    let ipt_rules = parse_iptables_save(ipt_raw, FIREWALL_STACK_V4, "INPUT");
    let adoptable: Vec<_> = ipt_rules.iter().filter(|r| r.adoptable).collect();
    assert_eq!(adoptable.len(), 3);
    assert_eq!(adoptable[0].port, "80");
    assert_eq!(adoptable[0].comment, "web http");
    assert_eq!(adoptable[1].port, "8000-8080");
    assert_eq!(adoptable[1].action, FIREWALL_ACTION_DENY);
    assert_eq!(adoptable[2].protocol, "udp");
    assert_eq!(adoptable[2].port, "53");

    // UFW status + app info + ufw.conf
    let mut apps = HashMap::new();
    let parsed_app = parse_ufw_app_info("Profile: OpenSSH\nPorts: 22/tcp\n");
    assert_eq!(parsed_app, "22/tcp");
    apps.insert("OpenSSH".to_string(), parsed_app);
    let ufw_raw = "\
[ 1] OpenSSH                    ALLOW IN    Anywhere
[ 2] 443/tcp                    ALLOW IN    203.0.113.0/24
[ 3] 80/tcp (v6)                ALLOW IN    Anywhere (v6)
[ 4] 9000/tcp                   ALLOW IN    Anywhere                   # lite-plus:r1
";
    let ufw_v4 = parse_ufw_status_apps(ufw_raw, FIREWALL_STACK_V4, &apps);
    assert_eq!(ufw_v4.len(), 2);
    assert!(ufw_v4[0].adoptable && ufw_v4[0].port == "22");
    assert!(ufw_v4[1].adoptable && ufw_v4[1].source == "203.0.113.0/24");
    let ufw_v6 = parse_ufw_status_apps(ufw_raw, FIREWALL_STACK_V6, &apps);
    assert_eq!(ufw_v6.len(), 1);
    assert_eq!(ufw_v6[0].port, "80");
    assert!(ufw_conf_enabled("# comment\nENABLED=yes\n"));
    assert!(!ufw_conf_enabled("ENABLED=no\n"));

    // nft ruleset + hooks + quoting + owner + stale decision
    let nft_raw = "\
table inet liteplus {
  chain input {
    tcp dport 22 accept # handle 1
  }
}
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    ip saddr 198.51.100.1 tcp dport 443 accept # handle 17
    tcp dport 8080 drop comment \"lite-plus:owned\" # handle 18
  }
}
";
    let nft_rules = parse_nft_ruleset(nft_raw);
    assert_eq!(nft_rules.len(), 1);
    assert!(nft_rules[0].adoptable);
    assert_eq!(nft_rules[0].port, "443");
    assert_eq!(nft_rules[0].source, "198.51.100.1");
    assert_eq!(nft_rules[0].comment, "nft inet filter input 17");

    let hooks = parse_nft_input_hooks(nft_raw);
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].table, "filter");
    assert!(nft_attach_live(
        "jump LITE_PLUS # handle 5",
        "tcp dport 22 accept comment \"lite-plus:keep\" # handle 9",
        true
    ));
    assert!(!nft_attach_live(
        "jump LITE_PLUS # handle 5\ntcp dport 22 accept comment \"lite-plus:old\" # handle 6",
        "tcp dport 22 accept comment \"lite-plus:keep\" # handle 9",
        true
    ));
    assert_eq!(
        nft_jump_handles("jump LITE_PLUS # handle 42\naccept # handle 43"),
        vec!["42"]
    );
    assert_eq!(
        nft_quoted_tokens(&["tcp".into(), "comment".into(), "lite-plus:1".into()]),
        vec!["tcp", "comment", "\"lite-plus:1\""]
    );
    assert!(iptables_filter_owned_by_host("", ":INPUT DROP [0:0]\n"));
    assert!(!iptables_filter_owned_by_host(
        "",
        ":INPUT ACCEPT [0:0]\n-A INPUT -j LITE_PLUS\n"
    ));
    assert!(!plus_rules_stale_decision(
        FIREWALL_BACKEND_UFW,
        false,
        true,
        false,
        false,
        true
    ));
    assert!(plus_rules_stale_decision(
        FIREWALL_BACKEND_NFT,
        true,
        true,
        true,
        false,
        true
    ));

    // firewalld & Windows & CapEff
    let fd_ports = parse_firewalld_ports("80/tcp 53/udp");
    assert_eq!(fd_ports.len(), 4);
    let fd_svc = parse_firewalld_service("ssh", "ssh\n  ports: 22/tcp\n");
    assert_eq!(fd_svc.len(), 2);
    let (svcs, ports) = parse_firewalld_host_dump("FIREWALLD_HOST_V1\nSERVICES ssh http\nPORTS 443/tcp\n");
    assert_eq!(svcs, vec!["ssh", "http"]);
    assert_eq!(ports, vec!["443/tcp"]);

    let win_raw = "Rule Name: Allow Web\nDirection: In\nAction: Allow\nProtocol: TCP\nLocalPort: 8080\nRemoteIP: Any\n";
    let win_rules = parse_windows_rules(win_raw);
    assert_eq!(win_rules.len(), 1);
    assert!(win_rules[0].adoptable && win_rules[0].port == "8080");
    assert_eq!(
        parse_windows_policy_line("Firewall Policy                       BlockInbound,AllowOutbound"),
        "blockinbound,allowoutbound"
    );
    assert_eq!(
        normalize_windows_policy("防火墙策略 阻止入站"),
        "blockinbound,allowoutbound"
    );
    assert!(cap_effective_has_net_admin("CapEff:\t0000000000001000\n"));
    assert!(!cap_effective_has_net_admin("CapEff:\t0000000000000000\n"));

    // SSH detection + rewrite
    assert_eq!(
        parse_ssh_config_ports("# Port 22\nPort 2222\nMatch User bob\n  Port 9999\n"),
        vec!["2222"]
    );
    assert!(ssh_config_includes_dropins("Include /etc/ssh/sshd_config.d/*.conf\n"));
    assert_eq!(
        parse_ssh_config_includes("Include sshd_config.d/*.conf\n", "/etc/ssh"),
        vec!["/etc/ssh/sshd_config.d/*.conf"]
    );
    let ss_out = "LISTEN 0 128 0.0.0.0:22022 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\n";
    assert_eq!(parse_ssh_listen_ports(ss_out), vec!["22022"]);
    assert_eq!(
        pick_detected_ssh_port(&["22".into(), "2222".into()], &[], true),
        "2222"
    );
    assert_eq!(
        comment_ssh_port_lines("  Port 22\nMatch User x\n  Port 2200\n"),
        "  # Port 22\nMatch User x\n  Port 2200\n"
    );
    assert!(rewrite_ssh_config_port("Port 22\n", "2222").ends_with("Port 2222\n"));

    // Keep, safety, stack rules, generators, boot, install plan
    assert_eq!(keep_port(" 22 "), "22");
    assert_eq!(keep_port("70000"), "");
    assert!(port_spec_ok("8000-8080"));
    assert!(!port_spec_ok("8080-8000"));
    assert!(source_ok("198.51.100.0/24"));
    assert!(!source_ok("1.1.1.1; rm -rf /"));
    assert!(rule_id_ok("rule_1-a:b.c"));
    assert!(!rule_id_ok("bad id"));
    assert!(source_fits_stack("198.51.100.1/32", FIREWALL_STACK_V4));
    assert!(!source_fits_stack("198.51.100.1/32", FIREWALL_STACK_V6));
    assert!(source_fits_stack("2001:db8::/32", FIREWALL_STACK_V6));

    let sample_rule = FirewallRule {
        id: "r1".into(),
        enabled: true,
        action: FIREWALL_ACTION_ALLOW.into(),
        protocol: FIREWALL_PROTO_TCP.into(),
        port: "443".into(),
        stack: FIREWALL_STACK_V4.into(),
        comment: "HTTPS".into(),
        ..Default::default()
    };
    assert!(rule_safe(&sample_rule));
    assert!(nft_rule(&sample_rule).contains("comment \"lite-plus:r1\""));
    assert!(iptables_args(&sample_rule).contains(&"lite-plus:r1".to_string()));
    assert!(ufw_args(&sample_rule).contains(&"lite-plus:r1".to_string()));
    assert!(ufw_drop_all(FIREWALL_STACK_V6).contains(&"::/0".to_string()));
    let intent_with_rule = FirewallIntent {
        rules: vec![sample_rule.clone()],
        omit_keep: vec!["HTTPS".into()],
        ..Default::default()
    };
    assert!(filter_omitted_keep(&intent_with_rule, vec![sample_rule]).is_empty());
    assert!(intent_wants_marked_allows(
        &intent_with_rule,
        &[],
        FIREWALL_STACK_V4
    ));
    assert!(!intent_wants_marked_allows(
        &intent_with_rule,
        &[],
        FIREWALL_STACK_V6
    ));
    assert!(nft_table_script(&intent_with_rule, &[]).contains("priority -150"));
    assert!(owned_iptables_restore("-A LITE_PLUS -j ACCEPT\n-A OTHER -j DROP\n", "LITE_PLUS")
        .contains("-A LITE_PLUS -j ACCEPT"));
    assert!(firewall_boot_script().contains("load_prot"));
    assert!(firewall_boot_unit().contains("RemainAfterExit=yes"));
    assert_eq!(nftables_install_plan(|n| n == "apt-get").len(), 2);
    assert_eq!(nftables_install_plan(|n| n == "dnf").len(), 1);
    assert!(nftables_install_plan(|_| false).is_empty());
    assert_eq!(
        stacks_from_ips(&[
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        ]),
        (true, false)
    );
}

#[tokio::test]
async fn test_firewall_watchdog_and_backend_apply_rollback() {
    assert_eq!(
        endpoint_host_port_from("https://panel.example"),
        "panel.example:443"
    );
    assert_eq!(
        endpoint_host_port_from("http://127.0.0.1:25774/api"),
        "127.0.0.1:25774"
    );
    assert!(ip_literal("127.0.0.1"));
    assert!(ip_literal("[::1]"));
    assert!(!ip_literal("panel.example"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    assert!(dial_control_host(&format!("127.0.0.1:{port}")));
    accept_task.abort();

    // Fake backend testing apply -> persist, watchdog rollback, adopt rollback, default_deny conflict
    struct FakeBackend {
        outer: Vec<String>,
        restored: Mutex<Vec<Vec<u8>>>,
        reset_count: Mutex<usize>,
        applied_count: Mutex<usize>,
        adopted_keys: Mutex<Vec<String>>,
    }
    impl Backend for FakeBackend {
        fn name(&self) -> &str {
            FIREWALL_BACKEND_NFT
        }
        fn snapshot(&self) -> FirewallResultParams {
            FirewallResultParams {
                backend: FIREWALL_BACKEND_NFT.to_string(),
                privileged: true,
                supported: true,
                outer_managers: self.outer.clone(),
                outer_filter: !self.outer.is_empty(),
                ..Default::default()
            }
        }
        fn apply(&self, _intent: &FirewallIntent, _holes: &[FirewallHole]) -> Result<(), String> {
            *self.applied_count.lock().unwrap() += 1;
            Ok(())
        }
        fn adopt(&self, keys: &[String]) -> Result<(), String> {
            *self.adopted_keys.lock().unwrap() = keys.to_vec();
            Ok(())
        }
        fn dump(&self) -> Result<Vec<u8>, String> {
            Ok(b"prev-nft-dump".to_vec())
        }
        fn dump_host(&self) -> Result<Vec<u8>, String> {
            Ok(b"prev-host-dump".to_vec())
        }
        fn restore(&self, raw: &[u8]) -> Result<(), String> {
            self.restored.lock().unwrap().push(raw.to_vec());
            Ok(())
        }
        fn reset_owned(&self) -> Result<(), String> {
            *self.reset_count.lock().unwrap() += 1;
            Ok(())
        }
    }

    let tmp_data = tempfile::tempdir().unwrap();
    std::env::set_var("AGENT_DATA_DIR", tmp_data.path());

    // Default deny conflicts with outer UFW
    let conflict_eng = FakeBackend {
        outer: vec![FIREWALL_BACKEND_UFW.to_string()],
        restored: Mutex::new(Vec::new()),
        reset_count: Mutex::new(0),
        applied_count: Mutex::new(0),
        adopted_keys: Mutex::new(Vec::new()),
    };
    let mut deny_intent = FirewallIntent {
        revision: 1,
        default_deny4: true,
        ..Default::default()
    };
    let conflict_res = apply_with_backend(&conflict_eng, &mut deny_intent, vec![], || true);
    assert_eq!(conflict_res.status, FIREWALL_STATUS_ERROR);
    assert!(conflict_res.default_deny_blocked);

    // Watchdog failure triggers rollback & restores previous dump
    let rb_eng = FakeBackend {
        outer: Vec::new(),
        restored: Mutex::new(Vec::new()),
        reset_count: Mutex::new(0),
        applied_count: Mutex::new(0),
        adopted_keys: Mutex::new(Vec::new()),
    };
    let mut intent = FirewallIntent {
        revision: 2,
        block_ping4: true,
        ..Default::default()
    };
    let rb_res = apply_with_backend(&rb_eng, &mut intent, vec![], || false);
    assert_eq!(rb_res.status, FIREWALL_STATUS_ROLLED_BACK);
    assert_eq!(
        *rb_eng.restored.lock().unwrap(),
        vec![b"prev-nft-dump".to_vec()]
    );
    assert!(load_persist().is_none());

    // Successful apply unifies paired policy & persists state
    let ok_res = apply_with_backend(&rb_eng, &mut intent, vec![], || true);
    assert_eq!(ok_res.status, FIREWALL_STATUS_OK);
    assert!(ok_res.block_ping4 && ok_res.block_ping6);
    let persisted = load_persist().unwrap();
    assert_eq!(persisted.intent.revision, 2);
    assert!(persisted.intent.block_ping6);

    // Adopt rollback on watchdog failure
    let adopt_res = adopt_with_backend(&rb_eng, &["k1".into()], || false);
    assert_eq!(adopt_res.status, FIREWALL_STATUS_ROLLED_BACK);
    assert!(rb_eng
        .restored
        .lock()
        .unwrap()
        .contains(&b"prev-host-dump".to_vec()));
}

#[tokio::test]
async fn test_protection_state_bans_nft_helpers_log_hits_and_server_dispatch() {
    let tmp_data = tempfile::tempdir().unwrap();
    std::env::set_var("AGENT_DATA_DIR", tmp_data.path());

    // NFT timeout parsing & script builders
    assert_eq!(parse_nft_duration("1d2h3m4s"), 86400 + 7200 + 180 + 4);
    assert_eq!(parse_nft_duration("500ms"), 0);
    let set_raw = "table inet liteplus_protection {\n  set ban4 {\n    elements = { 203.0.113.1 timeout 600s expires 590s, 198.51.100.2 }\n  }\n}";
    let parsed_timeouts = parse_nft_set_timeouts(set_raw);
    assert_eq!(parsed_timeouts.get("203.0.113.1"), Some(&590));
    assert_eq!(parsed_timeouts.get("198.51.100.2"), Some(&-1));
    assert!(!timeout_needs_update(590, 592));
    assert!(timeout_needs_update(590, 600));
    assert!(timeout_needs_update(590, -1));
    assert!(!timeout_needs_update(-1, -1));

    let samples = parse_protection_counters(
        "  tcp dport 443 meter syn4_p1 { ip saddr limit rate over 10/second } counter packets 12 bytes 720 drop\n",
    );
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].dport, 443);
    assert_eq!(samples[0].prefix, "lp-prot counter 12");

    assert_eq!(sanitize_nft_name("p-1/a"), "p_1_a");
    assert_eq!(
        protection_dest_match("203.0.113.1"),
        ("ip daddr 203.0.113.1".to_string(), "skip".to_string())
    );
    assert_eq!(
        protection_dest_match("2001:db8::1"),
        ("skip".to_string(), "ip6 daddr 2001:db8::1".to_string())
    );

    let cfg = ProtectionConfig {
        revision: 10,
        enabled: true,
        runtime_enabled: false,
        whitelist: vec!["192.0.2.99".into()],
        sources: vec![ProtectionLogSource {
            id: "src1".into(),
            format: PROTECTION_LOG_NGINX_JSON.into(),
            path: "/var/log/nginx/access.json".into(),
            deploy_mode: PROTECTION_DEPLOY_DIRECT.into(),
            bind_protocol: "tcp".into(),
            bind_port: "443".into(),
            ..Default::default()
        }],
        policies: vec![ProtectionPolicy {
            id: "pol1".into(),
            enabled: true,
            mode: PROTECTION_MODE_OBSERVE.into(),
            protocol: "tcp".into(),
            port: "443".into(),
            syn_rate: 20,
            conn_limit: 50,
            request_window_sec: 60,
            request_threshold: 2,
            path_window_sec: 60,
            path_threshold: 1,
            paths: vec!["/.env".into()],
            path_status: vec![404],
            source_id: "src1".into(),
            ..Default::default()
        }],
        ..Default::default()
    };

    let script = protection_base_script(
        true,
        true,
        false,
        Some(&PersistedProtection {
            config: cfg.clone(),
            ..Default::default()
        }),
    );
    assert!(script.contains("table inet liteplus_protection"));
    assert!(script.contains("192.0.2.99"));
    assert!(script.contains("meter syn4_pol1"));
    assert!(script.contains("meter cl4_pol1"));

    // Preview path allowlist
    let pp = PersistedProtection {
        config: cfg.clone(),
        ..Default::default()
    };
    assert!(protection_preview_path_allowed(&pp, "src1", "/var/log/nginx/access.json"));
    assert!(!protection_preview_path_allowed(&pp, "src1", "/etc/shadow"));
    assert!(!protection_preview_path_allowed(&pp, "", "/var/log/../etc/passwd"));
    assert!(protection_preview_path_allowed(&pp, "", "/var/log/auth.log"));

    // Deduplicate sshd sources preferring journal:sshd
    let deduped = live_protection_sources(&[
        ProtectionLogSource {
            id: "f".into(),
            format: PROTECTION_LOG_SSHD.into(),
            path: "/var/log/auth.log".into(),
            ..Default::default()
        },
        ProtectionLogSource {
            id: "j".into(),
            format: PROTECTION_LOG_SSHD.into(),
            path: v2::PROTECTION_JOURNAL_SSHD.into(),
            ..Default::default()
        },
    ]);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].id, "j");

    // Apply config + ban + whitelist ignore + unban + group snapshot
    let res = apply_protection_config(cfg.clone());
    assert_eq!(res.status, PROTECTION_STATUS_OK);

    // Stale config revision ignored
    let mut stale_cfg = cfg.clone();
    stale_cfg.revision = 5;
    let stale_res = apply_protection_config(stale_cfg);
    assert_eq!(stale_res.error, "stale config ignored");

    // Whitelisted IP is not banned
    let future_exp = v2::format_protection_ban_expiry(None, 600);
    let wl_ban = protection_ban(
        ProtectionBanReason {
            event_id: "ev-wl".into(),
            ip: "192.0.2.99".into(),
            reason_type: v2::PROTECTION_REASON_REQUEST_RATE.into(),
            expires_at: future_exp.clone(),
            ..Default::default()
        },
        0,
    );
    assert_eq!(wl_ban.status, PROTECTION_STATUS_OK);
    assert!(wl_ban.applied_bans.is_empty());

    // Normal group ban + unban + stale ban rejected after revoke
    let now_s = v2::format_rfc3339_nano(Utc::now());
    let ban_res = protection_ban(
        ProtectionBanReason {
            event_id: "ev-1".into(),
            ip: "203.0.113.55".into(),
            reason_type: v2::PROTECTION_REASON_SHARED.into(),
            group_id: "grp-1".into(),
            created_at: now_s.clone(),
            expires_at: future_exp.clone(),
            ..Default::default()
        },
        1,
    );
    assert_eq!(ban_res.status, PROTECTION_STATUS_OK);
    assert_eq!(ban_res.applied_bans.len(), 1);

    let unban_res = protection_unban(ProtectionUnbanParams {
        ip: "203.0.113.55".into(),
        group_id: "grp-1".into(),
        revision: 2,
        reset_at: v2::format_rfc3339_nano(Utc::now() + chrono::Duration::seconds(1)),
        ..Default::default()
    });
    assert_eq!(unban_res.status, PROTECTION_STATUS_OK);
    assert!(unban_res.applied_bans.is_empty());

    // Stale group event after revoke ignored
    let reban = protection_ban(
        ProtectionBanReason {
            event_id: "ev-stale".into(),
            ip: "203.0.113.55".into(),
            reason_type: v2::PROTECTION_REASON_SHARED.into(),
            group_id: "grp-1".into(),
            created_at: now_s.clone(),
            expires_at: future_exp.clone(),
            ..Default::default()
        },
        1,
    );
    assert_eq!(reban.error, "revoked event ignored");

    // Group snapshot applies active bans & skips revoked ones
    let mut revoked = HashMap::new();
    revoked.insert(
        "203.0.113.55".to_string(),
        ProtectionRevoke {
            revision: 3,
            reset_at: v2::format_rfc3339_nano(Utc::now() + chrono::Duration::seconds(2)),
        },
    );
    let snap_res = apply_protection_group_snapshot(ProtectionGroupSnapshot {
        group: "grp-1".into(),
        revision: 3,
        bans: vec![
            ProtectionBanReason {
                event_id: "ev-snap-1".into(),
                ip: "198.51.100.77".into(),
                reason_type: v2::PROTECTION_REASON_SHARED.into(),
                group_id: "grp-1".into(),
                created_at: now_s.clone(),
                expires_at: future_exp,
                ..Default::default()
            },
            ProtectionBanReason {
                event_id: "ev-snap-revoked".into(),
                ip: "203.0.113.55".into(),
                reason_type: v2::PROTECTION_REASON_SHARED.into(),
                group_id: "grp-1".into(),
                created_at: now_s,
                expires_at: v2::format_protection_ban_expiry(None, 600),
                ..Default::default()
            },
        ],
        revoked,
    });
    assert_eq!(snap_res.status, PROTECTION_STATUS_OK);
    assert!(snap_res.applied_bans.iter().any(|b| b.ip == "198.51.100.77"));
    assert!(!snap_res.applied_bans.iter().any(|b| b.ip == "203.0.113.55"));

    // Log line hit enqueues observe report, peek + ack persists cleanly
    let now = Utc::now();
    let ts_str = v2::format_rfc3339_nano(now);
    let log_line = format!(
        r#"{{"ts":"{ts_str}","remote_addr":"198.51.100.200","server_port":443,"host":"app.example","method":"GET","uri":"/.env","protocol":"HTTP/1.1","status":404}}"#
    );
    let parsed_rec = parse_line(PROTECTION_LOG_NGINX_JSON, &log_line).unwrap();
    assert!(source_binds(&cfg.sources[0], &cfg.policies[0], &parsed_rec));
    let mut applied = HashSet::new();
    handle_log_line(&cfg, &cfg.sources[0], &log_line, now, &mut applied);
    let queued = peek_protection_reports();
    assert!(queued.iter().any(|r| {
        r.hits
            .iter()
            .any(|h| h.ip == "198.51.100.200" && h.reason_type == v2::PROTECTION_REASON_PATH_SCAN)
    }));
    let before_count = queued.len();
    ack_protection_reports(before_count);
    assert!(peek_protection_reports().is_empty());

    assert!(enqueue_protection_report(ProtectionReportParams {
        kind: v2::PROTECTION_KIND_REPORT.into(),
        ..Default::default()
    }));
    ack_protection_reports(1);

    assert!(protection_event_id("path_scan", "pol1", "1.2.3.4", now, None, 60)
        .starts_with("path_scan|pol1|1.2.3.4|"));

    // Server WS event dispatch (disabled remote control & enabled dispatch)
    reset_seen_events_for_test();
    let prev_cfg = flags::global();
    flags::set_global(Config {
        remote_control_enabled: false,
        endpoint: "http://127.0.0.1:1".into(),
        ..Default::default()
    });
    assert!(
        process_v2_event(
            None,
            v2::METHOD_AGENT_FIREWALL_SNAPSHOT,
            Some(&json!({"request_id": "req-fw-1"})),
            "ev-fw-disabled"
        )
        .await
    );
    assert!(
        process_v2_event(
            None,
            v2::METHOD_AGENT_PROTECTION_PRECHECK,
            Some(&json!({"request_id": "req-pr-1"})),
            "ev-pr-disabled"
        )
        .await
    );
    flags::set_global(prev_cfg);
}

#[tokio::test]
async fn test_b5_audit_fixes_parse_lf_watchdog_no_fallback_journal_timeout_and_ack_offload() {
    use std::net::TcpListener as StdTcpListener;

    use lite_plus_agent::protection::{ParseError, MAX_LINE_BYTES};
    use lite_plus_agent::server::protection_rpc::flush_protection_reports;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // B5-02: Unix LF stripping must not restore `\n` when `\r` is absent
    assert_eq!(
        parse_line(v2::PROTECTION_LOG_NGINX_JSON, "\n"),
        Err(ParseError::Invalid("empty line".to_string()))
    );
    assert_eq!(
        parse_line(v2::PROTECTION_LOG_NGINX_JSON, "\r\n"),
        Err(ParseError::Invalid("empty line".to_string()))
    );
    let prefix = r#"{"ts":"2026-04-12T10:00:00Z","remote_addr":"198.51.100.1","method":"GET","uri":"/"#;
    let suffix = r#"","protocol":"HTTP/2.0","status":200,"server_port":443}"#;
    let pad_len = MAX_LINE_BYTES - prefix.len() - suffix.len();
    let exact_line_with_lf = format!("{prefix}{}{suffix}\n", "a".repeat(pad_len));
    assert_eq!(exact_line_with_lf.len(), MAX_LINE_BYTES + 1);
    let rec = parse_line(v2::PROTECTION_LOG_NGINX_JSON, &exact_line_with_lf)
        .expect("65536-byte line with trailing LF must be accepted");
    assert_eq!(rec.ip, "198.51.100.1");
    let over_line_with_lf = format!("{prefix}{}{suffix}\n", "a".repeat(pad_len + 1));
    assert_eq!(
        parse_line(v2::PROTECTION_LOG_NGINX_JSON, &over_line_with_lf),
        Err(ParseError::Invalid("line too long".to_string()))
    );

    // B5-05: watchdog dial_control_host must NOT fall back to system DNS when dnsresolver fails
    let v4_listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ipv4 listener");
    let v4_port = v4_listener.local_addr().unwrap().port();
    let dns_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind mock udp dns");
    let dns_addr = dns_sock.local_addr().unwrap().to_string();
    let dns_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dns_hits_srv = dns_hits.clone();
    let dns_srv = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        for _ in 0..4 {
            let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await else {
                break;
            };
            if n < 12 {
                continue;
            }
            dns_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Echo header with QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN), zero answers
            let mut resp = Vec::with_capacity(n);
            resp.extend_from_slice(&buf[0..2]); // txid
            resp.extend_from_slice(&0x8183u16.to_be_bytes()); // NXDOMAIN
            resp.extend_from_slice(&buf[4..6]); // QDCOUNT
            resp.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
            resp.extend_from_slice(&buf[12..n]); // echo question
            let _ = dns_sock.send_to(&resp, peer).await;
        }
    });

    let prev_dns = lite_plus_agent::dnsresolver::get_current_dns_server();
    let prev_cfg = flags::global();
    flags::set_global(Config::default());
    lite_plus_agent::dnsresolver::set_custom_dns_server(&dns_addr);
    let hostport = format!("localhost:{v4_port}");
    let hp_neg = hostport.clone();
    let reached_with_nxdomain = tokio::task::spawn_blocking(move || dial_control_host(&hp_neg))
        .await
        .expect("spawn_blocking dial negative");
    lite_plus_agent::dnsresolver::clear_custom_dns_server();
    if !prev_dns.is_empty() {
        lite_plus_agent::dnsresolver::set_custom_dns_server(&prev_dns);
    }
    dns_srv.abort();
    assert!(
        dns_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "watchdog must actually query custom DNS via dnsresolver"
    );
    assert!(
        !reached_with_nxdomain,
        "watchdog must return false when dnsresolver returns NXDOMAIN instead of falling back to system DNS"
    );

    // Positive control: after clearing custom DNS, the exact same `localhost:{v4_port}` succeeds
    let hp_pos = hostport.clone();
    let reached_positive = tokio::task::spawn_blocking(move || dial_control_host(&hp_pos))
        .await
        .expect("spawn_blocking dial positive");
    flags::set_global(prev_cfg);
    drop(v4_listener);
    assert!(
        reached_positive,
        "positive control: dial_control_host(localhost:{v4_port}) must succeed once custom DNS is cleared"
    );

    // B5-07: Linux journal tail command enforces timeout and kills hung subprocess
    #[cfg(target_os = "linux")]
    {
        use std::time::Instant;
        use lite_plus_agent::protection::journal::read_journal_tail_with;

        let ok_lines = read_journal_tail_with(
            Duration::from_secs(2),
            "sh",
            &["-c", "printf 'l1\\nl2\\nl3\\n'"],
            2,
        )
        .expect("journal helper success");
        assert_eq!(ok_lines, vec!["l2".to_string(), "l3".to_string()]);

        let start = Instant::now();
        let err = read_journal_tail_with(
            Duration::from_millis(120),
            "sh",
            &["-c", "sleep 5"],
            10,
        )
        .expect_err("hung journal command must time out");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timeout took too long: {:?}",
            start.elapsed()
        );
    }

    // B5-06 & B5-09: flush_protection_reports offloads ack_protection_reports to spawn_blocking and preview tail is bounded
    let tmp = std::env::temp_dir().join(format!("lite-plus-b5-audit-fix-{}", rand::random::<u64>()));
    fs::create_dir_all(&tmp).unwrap();
    let prev_data_dir = std::env::var("AGENT_DATA_DIR").ok();
    std::env::set_var("AGENT_DATA_DIR", &tmp);

    // B5-09: >300 KiB log file preview stays bounded and returns tail records
    #[cfg(target_os = "linux")]
    {
        let big_log = tmp.join("big.json");
        let mut f = fs::File::create(&big_log).unwrap();
        let filler = r#"{"ts":"2026-04-12T10:00:00Z","remote_addr":"198.51.100.1","method":"GET","uri":"/old","protocol":"HTTP/2.0","status":200,"server_port":443}"#;
        for _ in 0..2500 {
            writeln!(f, "{filler}").unwrap();
        }
        writeln!(
            f,
            r#"{{"ts":"2026-04-12T10:01:00Z","remote_addr":"198.51.100.99","method":"GET","uri":"/tail","protocol":"HTTP/2.0","status":404,"server_port":443}}"#
        )
        .unwrap();
        f.flush().unwrap();
        drop(f);
        let big_path = big_log.to_string_lossy().into_owned();
        let _ = apply_protection_config(ProtectionConfig {
            revision: 1,
            enabled: false,
            sources: vec![ProtectionLogSource {
                id: "big".into(),
                format: v2::PROTECTION_LOG_NGINX_JSON.into(),
                path: big_path.clone(),
                deploy_mode: PROTECTION_DEPLOY_DIRECT.into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let prev = lite_plus_agent::firewall::protection_preview(v2::ProtectionPreviewParams {
            request_id: "req-tail".into(),
            source_id: "big".into(),
            path: big_path,
            format: v2::PROTECTION_LOG_NGINX_JSON.to_string(),
            limit: 8,
        });
        assert_eq!(prev.status, v2::PROTECTION_STATUS_OK, "preview err: {}", prev.error);
        assert!(prev.preview.iter().any(|p| p.ip == "198.51.100.99" && p.path == "/tail"));
    }

    // B5-06: mock HTTP server receives flushed report and acks cleanly via spawn_blocking
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = rpc_listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await;
            let body = br#"{"jsonrpc":"2.0","result":{"status":"ok"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(body).await;
            let _ = sock.shutdown().await;
        }
    });
    let prev_cfg2 = flags::global();
    flags::set_global(Config {
        endpoint: format!("http://{rpc_addr}"),
        token: "test-token".into(),
        ..Default::default()
    });
    let existing = peek_protection_reports().len();
    if existing > 0 {
        ack_protection_reports(existing);
    }
    assert!(enqueue_protection_report(ProtectionReportParams {
        kind: v2::PROTECTION_KIND_REPORT.into(),
        ..Default::default()
    }));
    flush_protection_reports(None).await;
    let _ = rpc_srv.await;
    assert!(peek_protection_reports().is_empty());

    flags::set_global(prev_cfg2);
    match prev_data_dir {
        Some(v) => std::env::set_var("AGENT_DATA_DIR", v),
        None => std::env::remove_var("AGENT_DATA_DIR"),
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn test_external_audit_agent_fixes_path_utf8_and_firewall_serial_order() {
    use lite_plus_agent::protection::normalize_path;
    use lite_plus_agent::server::firewall_rpc::enqueue_firewall_serialized;
    use std::sync::{Arc, Mutex};

    // ag-6-1: invalid percent escape followed by multi-byte UTF-8 must return Err, never panic
    for bad in ["/%日", "/%€x", "/%é", "/%zz", "/%1", "/%"] {
        let err = normalize_path(bad).expect_err(&format!("expected error for {bad}"));
        assert!(err.contains("invalid URL escape"), "unexpected err for {bad}: {err}");
    }
    assert_eq!(normalize_path("/hello%20world").unwrap(), "/hello world");

    // ag-3-1: firewall operations must execute strictly serially in FIFO arrival order
    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();

    let log1 = Arc::clone(&log);
    enqueue_firewall_serialized(move || {
        log1.lock().unwrap().push("start-1");
        std::thread::sleep(Duration::from_millis(40));
        log1.lock().unwrap().push("end-1");
    });
    let log2 = Arc::clone(&log);
    enqueue_firewall_serialized(move || {
        log2.lock().unwrap().push("start-2");
        log2.lock().unwrap().push("end-2");
        let _ = done_tx.send(());
    });

    tokio::time::timeout(Duration::from_secs(5), done_rx)
        .await
        .expect("firewall worker timed out")
        .unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["start-1", "end-1", "start-2", "end-2"]
    );
}
