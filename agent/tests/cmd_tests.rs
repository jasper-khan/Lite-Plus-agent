use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use lite_plus_agent::cmd::flags::{self, Config};
use lite_plus_agent::cmd::root::{
    load_effective_config_with_hooks, parse_cli_args, strip_deprecated_args,
    validate_runtime_config, RemoteControlHooks, Subcommand,
};
use lite_plus_agent::cmd::savedtoken::{
    apply_saved_agent_token_from, load_saved_agent_token, AUTO_DISCOVERY_RETIRED_MESSAGE,
};
use lite_plus_agent::remotecontrol;

fn valid_runtime_config() -> Config {
    Config {
        interval: 3.0,
        reconnect_interval: 5,
        info_report_interval: 5,
        max_retries: 3,
        protocol_version: 2,
        ..Config::default()
    }
}

fn hooks_with(
    env: HashMap<String, String>,
    state_path: Option<PathBuf>,
    prior_host: bool,
) -> RemoteControlHooks {
    RemoteControlHooks {
        persist_migrated: Box::new(lite_plus_agent::cmd::root::persist_migrated_remote_control),
        state_path: Box::new(move || state_path.clone()),
        looks_like_prior_host_install: Box::new(move || prior_host),
        env_lookup: Box::new(move |k| env.get(k).cloned()),
    }
}

fn vec_strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn test_validate_runtime_config() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Config)>, bool)> = vec![
        ("defaults", Box::new(|_| {}), true),
        ("zero interval", Box::new(|c| c.interval = 0.0), false),
        ("nan interval", Box::new(|c| c.interval = f64::NAN), false),
        ("inf interval", Box::new(|c| c.interval = f64::INFINITY), false),
        ("huge duration-overflow interval 1e20", Box::new(|c| c.interval = 1e20), false),
        ("huge duration-overflow interval MAX", Box::new(|c| c.interval = f64::MAX), false),
        ("zero reconnect interval", Box::new(|c| c.reconnect_interval = 0), false),
        ("zero info interval", Box::new(|c| c.info_report_interval = 0), false),
        ("negative retries", Box::new(|c| c.max_retries = -1), false),
        ("invalid month day", Box::new(|c| c.month_rotate = 32), false),
        ("invalid month time", Box::new(|c| c.month_rotate_time = "25:00:00".into()), false),
        ("month time ok", Box::new(|c| c.month_rotate_time = "00:00:00".into()), true),
        ("invalid timezone", Box::new(|c| c.month_rotate_timezone = "Not/AZone".into()), false),
        ("shanghai timezone", Box::new(|c| c.month_rotate_timezone = "Asia/Shanghai".into()), true),
        ("invalid protocol", Box::new(|c| c.protocol_version = 3), false),
        ("protocol v1 removed", Box::new(|c| c.protocol_version = 1), false),
        ("protocol 0 means 2", Box::new(|c| c.protocol_version = 0), true),
        ("protocol 2 ok", Box::new(|c| c.protocol_version = 2), true),
        ("ipv4 preferred", Box::new(|c| c.prefer_ip_version = "4".into()), true),
        ("invalid preferred IP", Box::new(|c| c.prefer_ip_version = "auto".into()), false),
        (
            "Cloudflare Access credentials",
            Box::new(|c| {
                c.cf_access_client_id = "access-id".into();
                c.cf_access_client_secret = "access-secret".into();
            }),
            true,
        ),
        (
            "Cloudflare Access client ID only",
            Box::new(|c| c.cf_access_client_id = "access-id".into()),
            false,
        ),
        (
            "Cloudflare Access client secret only",
            Box::new(|c| c.cf_access_client_secret = "access-secret".into()),
            false,
        ),
        ("empty udp probe", Box::new(|c| c.nodemgt_udp_probe = "".into()), true),
        ("udp probe host port", Box::new(|c| c.nodemgt_udp_probe = "127.0.0.1:3478".into()), true),
        ("invalid udp probe", Box::new(|c| c.nodemgt_udp_probe = "not-a-host-port".into()), false),
    ];

    for (name, mutate, valid) in cases {
        let mut cfg = valid_runtime_config();
        mutate(&mut cfg);
        let res = validate_runtime_config(&cfg);
        assert_eq!(res.is_ok(), valid, "case {name}: got {res:?}");
    }
}

#[test]
fn test_root_cmd_enables_auto_update_by_default() {
    assert!(!Config::default().disable_auto_update);
}

#[test]
fn test_root_restores_firewall_before_auto_update() {
    let text = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/cmd/root.rs")).unwrap();
    let restore = text.find("server::restore_persisted_firewall()");
    let watch = text.find("tokio::spawn(server::watch_persisted_firewall())");
    let upd = text.find("update::check_and_update()");
    assert!(restore.is_some() && watch.is_some() && upd.is_some());
    assert!(restore.unwrap() < upd.unwrap());
    assert!(watch.unwrap() < upd.unwrap());
}

#[test]
fn test_load_effective_config_precedence() {
    let cases = [
        ("explicit disable flag overrides config file", false, "", vec!["--disable-auto-update"], true),
        ("config file keeps automatic updates enabled", false, "", vec![], false),
        ("environment enables automatic updates", true, "false", vec![], false),
        ("explicit false flag overrides environment and config", true, "true", vec!["--disable-auto-update=false"], false),
    ];

    for (name, file_val, env_val, args, want) in cases {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("agent.json");
        let body = if file_val {
            r#"{"disable_auto_update":true}"#
        } else {
            r#"{"disable_auto_update":false}"#
        };
        fs::write(&config_path, body).unwrap();

        let mut env = HashMap::new();
        if !env_val.is_empty() {
            env.insert("AGENT_DISABLE_AUTO_UPDATE".to_string(), env_val.to_string());
        }
        let mut cfg = Config {
            config_file: config_path.to_string_lossy().into_owned(),
            ..Config::default()
        };
        let parsed = parse_cli_args(&vec_strings(&args), &mut cfg).unwrap();
        let hooks = hooks_with(env, Some(dir.path().join(remotecontrol::STATE_FILE_NAME)), false);
        load_effective_config_with_hooks(&parsed, &mut cfg, &hooks).unwrap();
        assert_eq!(cfg.disable_auto_update, want, "case {name}");
    }
}

#[test]
fn test_json_without_remote_key_defaults_off() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("agent.json");
    fs::write(&config_path, r#"{"endpoint":"http://example","token":"secret"}"#).unwrap();

    let mut cfg = Config {
        config_file: config_path.to_string_lossy().into_owned(),
        ..Config::default()
    };
    let parsed = parse_cli_args(&[], &mut cfg).unwrap();
    let hooks = hooks_with(HashMap::new(), Some(dir.path().join(remotecontrol::STATE_FILE_NAME)), false);
    load_effective_config_with_hooks(&parsed, &mut cfg, &hooks).unwrap();
    assert!(!cfg.remote_control_enabled);
    let persisted = fs::read_to_string(&config_path).unwrap();
    assert!(!persisted.contains("\"remote_control_enabled\""));
}

#[test]
fn test_persisted_state_and_flag_override_remote_control() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join(remotecontrol::STATE_FILE_NAME);

    // Persisted true enables remote control.
    remotecontrol::write_atomic(&state_path, true).unwrap();
    let mut cfg = Config::default();
    let parsed = parse_cli_args(&[], &mut cfg).unwrap();
    let hooks = hooks_with(HashMap::new(), Some(state_path.clone()), false);
    load_effective_config_with_hooks(&parsed, &mut cfg, &hooks).unwrap();
    assert!(cfg.remote_control_enabled);

    // Explicit --enable-remote-control=false overrides persisted true.
    let mut cfg2 = Config::default();
    let parsed2 = parse_cli_args(&vec_strings(&["--enable-remote-control=false"]), &mut cfg2).unwrap();
    let hooks2 = hooks_with(HashMap::new(), Some(state_path.clone()), false);
    load_effective_config_with_hooks(&parsed2, &mut cfg2, &hooks2).unwrap();
    assert!(!cfg2.remote_control_enabled);

    // Persisted false stays off.
    remotecontrol::write_atomic(&state_path, false).unwrap();
    let mut cfg3 = Config::default();
    let parsed3 = parse_cli_args(&[], &mut cfg3).unwrap();
    let hooks3 = hooks_with(HashMap::new(), Some(state_path), false);
    load_effective_config_with_hooks(&parsed3, &mut cfg3, &hooks3).unwrap();
    assert!(!cfg3.remote_control_enabled);
}

#[test]
fn test_disable_web_ssh_migrations() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join(remotecontrol::STATE_FILE_NAME);

    // disable_web_ssh: true -> remote_control_enabled: false
    let p1 = dir.path().join("c1.json");
    fs::write(&p1, r#"{"disable_web_ssh":true}"#).unwrap();
    let mut c1 = Config { config_file: p1.to_string_lossy().into_owned(), ..Config::default() };
    let parsed1 = parse_cli_args(&[], &mut c1).unwrap();
    load_effective_config_with_hooks(&parsed1, &mut c1, &hooks_with(HashMap::new(), Some(state_path.clone()), false)).unwrap();
    assert!(!c1.remote_control_enabled);
    let body1 = fs::read_to_string(&p1).unwrap();
    assert!(body1.contains("\"remote_control_enabled\""));
    assert!(!body1.contains("disable_web_ssh"));

    // disable_web_ssh: false -> remote_control_enabled: true
    let p2 = dir.path().join("c2.json");
    fs::write(&p2, r#"{"disable_web_ssh":false}"#).unwrap();
    let mut c2 = Config { config_file: p2.to_string_lossy().into_owned(), ..Config::default() };
    let parsed2 = parse_cli_args(&[], &mut c2).unwrap();
    load_effective_config_with_hooks(&parsed2, &mut c2, &hooks_with(HashMap::new(), Some(state_path.clone()), false)).unwrap();
    assert!(c2.remote_control_enabled);
    let body2 = fs::read_to_string(&p2).unwrap();
    assert!(body2.contains("\"remote_control_enabled\": true"));
    assert!(!body2.contains("disable_web_ssh"));

    // Persist failure aborts and leaves original config untouched.
    let p3 = dir.path().join("c3.json");
    fs::write(&p3, r#"{"disable_web_ssh":true}"#).unwrap();
    let mut c3 = Config { config_file: p3.to_string_lossy().into_owned(), ..Config::default() };
    let parsed3 = parse_cli_args(&[], &mut c3).unwrap();
    let fail_hooks = RemoteControlHooks {
        persist_migrated: Box::new(|_, _| Err("persist failed".to_string())),
        state_path: Box::new({
            let sp = state_path.clone();
            move || Some(sp.clone())
        }),
        looks_like_prior_host_install: Box::new(|| false),
        env_lookup: Box::new(|_| None),
    };
    assert!(load_effective_config_with_hooks(&parsed3, &mut c3, &fail_hooks).is_err());
    assert!(fs::read_to_string(&p3).unwrap().contains("disable_web_ssh"));

    // --enable-remote-control=false wins over disable_web_ssh: false and migrates file.
    let p4 = dir.path().join("c4.json");
    fs::write(&p4, r#"{"disable_web_ssh":false}"#).unwrap();
    let mut c4 = Config { config_file: p4.to_string_lossy().into_owned(), ..Config::default() };
    let parsed4 = parse_cli_args(&vec_strings(&["--enable-remote-control=false"]), &mut c4).unwrap();
    load_effective_config_with_hooks(&parsed4, &mut c4, &hooks_with(HashMap::new(), Some(state_path.clone()), false)).unwrap();
    assert!(!c4.remote_control_enabled);
    let body4 = fs::read_to_string(&p4).unwrap();
    assert!(!body4.contains("disable_web_ssh"));
    assert!(body4.contains("\"remote_control_enabled\": false"));

    // --enable-remote-control wins over disable_web_ssh: true and migrates file.
    let p5 = dir.path().join("c5.json");
    fs::write(&p5, r#"{"disable_web_ssh":true}"#).unwrap();
    let mut c5 = Config { config_file: p5.to_string_lossy().into_owned(), ..Config::default() };
    let parsed5 = parse_cli_args(&vec_strings(&["--enable-remote-control"]), &mut c5).unwrap();
    load_effective_config_with_hooks(&parsed5, &mut c5, &hooks_with(HashMap::new(), Some(state_path.clone()), false)).unwrap();
    assert!(c5.remote_control_enabled);
    let body5 = fs::read_to_string(&p5).unwrap();
    assert!(!body5.contains("disable_web_ssh"));
    assert!(body5.contains("\"remote_control_enabled\": true"));

    // remote_control_enabled: false wins over leftover disable_web_ssh: false.
    let p6 = dir.path().join("c6.json");
    fs::write(&p6, r#"{"remote_control_enabled":false,"disable_web_ssh":false}"#).unwrap();
    let mut c6 = Config { config_file: p6.to_string_lossy().into_owned(), ..Config::default() };
    let parsed6 = parse_cli_args(&[], &mut c6).unwrap();
    load_effective_config_with_hooks(&parsed6, &mut c6, &hooks_with(HashMap::new(), Some(state_path), false)).unwrap();
    assert!(!c6.remote_control_enabled);
    assert!(!fs::read_to_string(&p6).unwrap().contains("disable_web_ssh"));
}

#[test]
fn test_env_and_flag_remote_control_and_prior_host_install() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join(remotecontrol::STATE_FILE_NAME);

    // Env enables remote control.
    let mut env = HashMap::new();
    env.insert("AGENT_REMOTE_CONTROL_ENABLED".to_string(), "true".to_string());
    let mut cfg = Config::default();
    let parsed = parse_cli_args(&[], &mut cfg).unwrap();
    load_effective_config_with_hooks(&parsed, &mut cfg, &hooks_with(env, Some(state_path.clone()), false)).unwrap();
    assert!(cfg.remote_control_enabled);

    // --enable-remote-control wins over --disable-web-ssh.
    let mut cfg2 = Config::default();
    let parsed2 = parse_cli_args(
        &vec_strings(&["--enable-remote-control", "--disable-web-ssh"]),
        &mut cfg2,
    )
    .unwrap();
    load_effective_config_with_hooks(&parsed2, &mut cfg2, &hooks_with(HashMap::new(), Some(state_path.clone()), false)).unwrap();
    assert!(cfg2.remote_control_enabled);

    // Prior host install keeps remote control on and persists state file.
    let mut cfg3 = Config::default();
    let parsed3 = parse_cli_args(&[], &mut cfg3).unwrap();
    load_effective_config_with_hooks(&parsed3, &mut cfg3, &hooks_with(HashMap::new(), Some(state_path.clone()), true)).unwrap();
    assert!(cfg3.remote_control_enabled);
    assert_eq!(remotecontrol::read(&state_path).unwrap(), Some(true));
}

#[test]
fn test_load_effective_config_legacy_auto_discovery_and_udp_probe() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join(remotecontrol::STATE_FILE_NAME);
    let config_path = dir.path().join("agent.json");
    fs::write(
        &config_path,
        r#"{"endpoint":"http://example","auto_discovery_key":"legacy-key","nodemgt_udp_probe":"10.0.0.1:3478"}"#,
    )
    .unwrap();

    let mut cfg = Config {
        config_file: config_path.to_string_lossy().into_owned(),
        ..Config::default()
    };
    let parsed = parse_cli_args(&[], &mut cfg).unwrap();
    load_effective_config_with_hooks(&parsed, &mut cfg, &hooks_with(HashMap::new(), Some(state_path.clone()), false)).unwrap();
    assert_eq!(cfg.token, "");
    assert_eq!(cfg.auto_discovery_key, "legacy-key");
    assert_eq!(cfg.nodemgt_udp_probe, "10.0.0.1:3478");

    // Env overrides JSON for both fields.
    let mut env = HashMap::new();
    env.insert("AGENT_AUTO_DISCOVERY_KEY".to_string(), "env-key".to_string());
    env.insert("AGENT_NODEMGT_UDP_PROBE".to_string(), "127.0.0.1:9".to_string());
    let mut cfg2 = Config {
        config_file: config_path.to_string_lossy().into_owned(),
        ..Config::default()
    };
    let parsed2 = parse_cli_args(&[], &mut cfg2).unwrap();
    load_effective_config_with_hooks(&parsed2, &mut cfg2, &hooks_with(env, Some(state_path), false)).unwrap();
    assert_eq!(cfg2.auto_discovery_key, "env-key");
    assert_eq!(cfg2.nodemgt_udp_probe, "127.0.0.1:9");

    // UDP probe validation and non-clobbering setter.
    flags::set_udp_probe("127.0.0.1:9").unwrap();
    assert_eq!(flags::udp_probe(), "127.0.0.1:9");
    assert!(flags::set_udp_probe("also-bad").is_err());
    assert_eq!(flags::udp_probe(), "127.0.0.1:9");
    flags::set_udp_probe("").unwrap();
    assert_eq!(flags::udp_probe(), "");
}

#[test]
fn test_cli_unknown_flags_deprecated_strip_and_subcommands() {
    let raw = vec_strings(&[
        "-autoUpdate",
        "--memory-mode-available",
        "--unknown-future-flag",
        "-e",
        "https://panel.example",
        "-t",
        "tok",
        "-u",
        "check-mem",
    ]);
    let cleaned = strip_deprecated_args(&raw);
    assert!(!cleaned.iter().any(|s| s.contains("autoUpdate")));
    assert!(!cleaned.iter().any(|s| s.contains("memory-mode-available")));

    let mut cfg = Config::default();
    let parsed = parse_cli_args(&cleaned, &mut cfg).unwrap();
    assert_eq!(parsed.subcommand_or_root(), Subcommand::CheckMem);
    assert_eq!(cfg.endpoint, "https://panel.example");
    assert_eq!(cfg.token, "tok");
    assert!(cfg.ignore_unsafe_cert);

    // Combined short bool + value flag (`-ut mytoken`).
    let mut cfg_combo = Config::default();
    let parsed_combo = parse_cli_args(&vec_strings(&["-ut", "mytoken"]), &mut cfg_combo).unwrap();
    assert_eq!(parsed_combo.subcommand_or_root(), Subcommand::Root);
    assert!(cfg_combo.ignore_unsafe_cert);
    assert_eq!(cfg_combo.token, "mytoken");

    // Unknown flag value, `--` args, and non-first positionals must not trigger subcommands (F-08).
    for args in [
        vec!["--unknown-flag", "help", "-t", "tok"],
        vec!["-x", "help", "-t", "tok"],
        vec!["--", "check-mem"],
        vec!["extra", "check-mem"],
    ] {
        let mut c = Config::default();
        let p = parse_cli_args(&vec_strings(&args), &mut c).unwrap();
        assert_eq!(p.subcommand_or_root(), Subcommand::Root, "args={args:?}");
        if args.contains(&"tok") {
            assert_eq!(c.token, "tok", "args={args:?}");
        }
    }

    // Unknown char inside combined short cluster stops parsing the remainder of that cluster (F-08).
    let mut cfg_short_cluster = Config::default();
    let _ = parse_cli_args(&vec_strings(&["-uXt", "tok"]), &mut cfg_short_cluster).unwrap();
    assert!(cfg_short_cluster.ignore_unsafe_cert);
    assert_eq!(cfg_short_cluster.token, "");

    // Duplicate --config uses the last specified file, and --interval inf stays rejected.
    let dir = tempfile::tempdir().unwrap();
    let cfg_a = dir.path().join("a.json");
    let cfg_b = dir.path().join("b.json");
    fs::write(&cfg_a, r#"{"token":"from-a"}"#).unwrap();
    fs::write(&cfg_b, r#"{"token":"from-b"}"#).unwrap();
    let mut cfg_dup = Config::default();
    let dup_args = vec![
        "--config".to_string(),
        cfg_a.to_string_lossy().into_owned(),
        "--config".to_string(),
        cfg_b.to_string_lossy().into_owned(),
        "--interval".to_string(),
        "inf".to_string(),
    ];
    let parsed_dup = parse_cli_args(&dup_args, &mut cfg_dup).unwrap();
    load_effective_config_with_hooks(
        &parsed_dup,
        &mut cfg_dup,
        &hooks_with(HashMap::new(), Some(dir.path().join(remotecontrol::STATE_FILE_NAME)), false),
    )
    .unwrap();
    assert_eq!(cfg_dup.token, "from-b");
    assert!(validate_runtime_config(&cfg_dup).is_err());

    // cgroup CPU parsers including overflow boundary inputs (F-05).
    assert_eq!(lite_plus_agent::cmd::memory::parse_cpu_max("max 100000"), None);
    assert_eq!(lite_plus_agent::cmd::memory::parse_cpu_max("150000 100000"), Some(2));
    assert!(lite_plus_agent::cmd::memory::parse_cpu_max(&format!("{} 100000", i64::MAX)).is_some());
    assert_eq!(lite_plus_agent::cmd::memory::parse_cpu_set("0-1,4"), Some(3));
    let _ = lite_plus_agent::cmd::memory::parse_cpu_set("0-2147483647");
}

#[test]
fn test_saved_agent_token_behaviors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auto-discovery.json");
    fs::write(&path, r#"{"uuid":"node-uuid","token":"saved-token"}"#).unwrap();

    // Uses existing file when legacy marker set and token empty.
    let mut cfg = Config {
        auto_discovery_key: "legacy-key".into(),
        ..Config::default()
    };
    let res = apply_saved_agent_token_from(&mut cfg, &path).unwrap();
    assert_eq!(cfg.token, "saved-token");
    assert!(res.used_saved_file);
    assert_eq!(res.uuid, "node-uuid");

    // Keeps explicit token even when legacy marker set.
    let mut cfg2 = Config {
        token: "cli-token".into(),
        auto_discovery_key: "legacy-key".into(),
        ..Config::default()
    };
    let res2 = apply_saved_agent_token_from(&mut cfg2, &path).unwrap();
    assert_eq!(cfg2.token, "cli-token");
    assert!(!res2.used_saved_file);

    // Ignores leftover file without legacy marker.
    let mut cfg3 = Config::default();
    let res3 = apply_saved_agent_token_from(&mut cfg3, &path).unwrap();
    assert_eq!(cfg3.token, "");
    assert!(!res3.used_saved_file);

    // Fails when missing.
    let mut cfg4 = Config {
        auto_discovery_key: "legacy-key".into(),
        ..Config::default()
    };
    let missing = dir.path().join("missing.json");
    let err = apply_saved_agent_token_from(&mut cfg4, &missing).unwrap_err();
    assert!(err.contains(AUTO_DISCOVERY_RETIRED_MESSAGE));
    assert_eq!(cfg4.token, "");

    // Fails when corrupt or empty or missing fields.
    for body in [
        r#"{"uuid":"#,
        r#"{"uuid":"","token":"saved-token"}"#,
        r#"{"uuid":"node-uuid","token":""}"#,
        r#"{"uuid":"node-uuid"}"#,
        " \n",
    ] {
        let p = dir.path().join("bad.json");
        fs::write(&p, body).unwrap();
        let mut c = Config {
            auto_discovery_key: "legacy-key".into(),
            ..Config::default()
        };
        assert!(apply_saved_agent_token_from(&mut c, &p).is_err(), "body: {body}");
        assert_eq!(c.token, "");
    }

    let empty_id = dir.path().join("empty_id.json");
    fs::write(&empty_id, r#"{"uuid":"","token":""}"#).unwrap();
    assert!(load_saved_agent_token(&empty_id).is_err());
}
