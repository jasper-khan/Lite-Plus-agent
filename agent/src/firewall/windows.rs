pub const WINDOWS_GROUP: &str = "Lite Plus";

pub fn parse_windows_policy_line(line: &str) -> String {
    let trim = line.trim();
    let lower = trim.to_ascii_lowercase();
    if lower.starts_with("firewall policy") || trim.contains("防火墙策略") {
        return normalize_windows_policy(trim);
    }
    String::new()
}

pub fn normalize_windows_policy(raw: &str) -> String {
    let compact = raw.replace(' ', "").to_ascii_lowercase();
    if compact.contains("blockinboundalways") || raw.contains("始终阻止") {
        return "blockinboundalways,allowoutbound".to_string();
    }
    if compact.contains("blockinbound") || raw.contains("阻止入站") {
        return "blockinbound,allowoutbound".to_string();
    }
    if compact.contains("allowinbound") || raw.contains("允许入站") {
        return "allowinbound,allowoutbound".to_string();
    }
    let last = raw.split_whitespace().last().unwrap_or("");
    if last.contains(',') {
        return last.to_string();
    }
    String::new()
}

#[cfg(target_os = "windows")]
pub mod imp {
    use super::*;
    use crate::firewall::engine::{
        enabled_rules, get_last_windows_policy, intent_idle, live_holes, load_persist,
        set_last_windows_policy, stack_allowed, Backend,
    };
    use crate::firewall::exec::{run_cmd, CMD_TIMEOUT, DUMP_TIMEOUT};
    use crate::firewall::keep::{each_keep_rule, hole_safe, keep_rules};
    use crate::firewall::parse::{all_ports, parse_windows_rules};
    use crate::firewall::ssh::detected_ssh_port;
    use crate::protocol::v2::{
        FirewallHole, FirewallIntent, FirewallResultParams, FirewallRule, FIREWALL_ACTION_ALLOW,
        FIREWALL_ACTION_DENY, FIREWALL_BACKEND_WINDOWS, FIREWALL_KIND_SNAPSHOT, FIREWALL_STATUS_OK,
        FIREWALL_STACK_V4, FIREWALL_STACK_V6,
    };
    use std::collections::HashSet;
    use std::fs;

    pub struct WindowsBackend;

    pub fn current_windows_backend() -> Box<dyn Backend> {
        Box::new(WindowsBackend)
    }

    pub fn watch_ready() -> bool {
        true
    }

    pub fn probe_owned_watch() -> (bool, bool) {
        let live = run_cmd(
            CMD_TIMEOUT,
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "show",
                "rule",
                &format!("group={WINDOWS_GROUP}"),
            ],
        )
        .map(|out| out.contains(WINDOWS_GROUP))
        .unwrap_or(false);
        (false, live)
    }

    pub fn capture_aux() -> (bool, bool) {
        (windows_ping_blocked(4), windows_ping_blocked(6))
    }

    pub fn restore_aux(v4: bool, v6: bool) {
        let _ = apply_windows_ping(v4, v6);
    }

    impl Backend for WindowsBackend {
        fn name(&self) -> &str {
            FIREWALL_BACKEND_WINDOWS
        }

        fn snapshot(&self) -> FirewallResultParams {
            let out = run_cmd(
                CMD_TIMEOUT,
                "netsh",
                &["advfirewall", "firewall", "show", "rule", "name=all", "dir=in"],
            )
            .unwrap_or_default();
            FirewallResultParams {
                kind: FIREWALL_KIND_SNAPSHOT.to_string(),
                status: FIREWALL_STATUS_OK.to_string(),
                backend: FIREWALL_BACKEND_WINDOWS.to_string(),
                privileged: true,
                supported: true,
                keep_rules: keep_rules(&FirewallIntent::default()),
                ssh_port: detected_ssh_port(),
                host_rules: parse_windows_rules(&out),
                block_ping4: windows_ping_blocked(4),
                block_ping6: windows_ping_blocked(6),
                ..Default::default()
            }
        }

        fn apply(&self, intent: &FirewallIntent, holes: &[FirewallHole]) -> Result<(), String> {
            let saved_policy = remember_windows_policy();
            if intent.default_deny4 || intent.default_deny6 {
                let current = windows_firewall_policy().to_ascii_lowercase().replace(' ', "");
                if current.contains("blockinbound") {
                    let _ = run_cmd(
                        CMD_TIMEOUT,
                        "netsh",
                        &[
                            "advfirewall",
                            "set",
                            "allprofiles",
                            "firewallpolicy",
                            "allowinbound,allowoutbound",
                        ],
                    );
                }
            }
            let _ = clear_windows_group();
            apply_windows_ping(intent.block_ping4, intent.block_ping6)?;
            let holes = live_holes(intent, holes);
            if intent_idle(intent) {
                if !saved_policy.is_empty() {
                    run_cmd(
                        CMD_TIMEOUT,
                        "netsh",
                        &["advfirewall", "set", "allprofiles", "firewallpolicy", &saved_policy],
                    )?;
                }
                return Ok(());
            }
            for rule in enabled_rules(intent) {
                if !stack_allowed(&rule.stack) {
                    continue;
                }
                add_windows_rule(&rule)?;
            }
            if intent.default_deny4 || intent.default_deny6 {
                for hole in &holes {
                    if !stack_allowed(&hole.stack) || !hole_safe(hole) {
                        continue;
                    }
                    add_windows_rule(&FirewallRule {
                        id: format!("hole-{}-{}", hole.stack, hole.port),
                        enabled: true,
                        action: FIREWALL_ACTION_ALLOW.to_string(),
                        protocol: hole.protocol.clone(),
                        port: hole.port.clone(),
                        stack: hole.stack.clone(),
                        comment: hole.comment.clone(),
                        ..Default::default()
                    })?;
                }
                let mut keep_err = None;
                each_keep_rule(intent, |rule| {
                    if keep_err.is_some() {
                        return;
                    }
                    if let Err(e) = add_windows_rule(&rule) {
                        keep_err = Some(e);
                    }
                });
                if let Some(e) = keep_err {
                    return Err(e);
                }
                if !intent.default_deny4 && stack_allowed(FIREWALL_STACK_V4) {
                    add_windows_allow_any(FIREWALL_STACK_V4)?;
                }
                if !intent.default_deny6 && stack_allowed(FIREWALL_STACK_V6) {
                    add_windows_allow_any(FIREWALL_STACK_V6)?;
                }
                set_last_windows_policy(saved_policy);
                run_cmd(
                    CMD_TIMEOUT,
                    "netsh",
                    &[
                        "advfirewall",
                        "set",
                        "allprofiles",
                        "firewallpolicy",
                        "blockinbound,allowoutbound",
                    ],
                )?;
            } else if !saved_policy.is_empty() {
                run_cmd(
                    CMD_TIMEOUT,
                    "netsh",
                    &["advfirewall", "set", "allprofiles", "firewallpolicy", &saved_policy],
                )?;
            }
            Ok(())
        }

        fn adopt(&self, keys: &[String]) -> Result<(), String> {
            let wanted: HashSet<&str> = keys.iter().map(String::as_str).collect();
            let out = run_cmd(
                CMD_TIMEOUT,
                "netsh",
                &["advfirewall", "firewall", "show", "rule", "name=all", "dir=in"],
            )
            .unwrap_or_default();
            for rule in parse_windows_rules(&out) {
                if !wanted.contains(rule.key.as_str()) || !rule.adoptable || rule.comment.is_empty()
                {
                    continue;
                }
                let name_arg = format!("name={}", rule.comment);
                run_cmd(
                    CMD_TIMEOUT,
                    "netsh",
                    &["advfirewall", "firewall", "delete", "rule", &name_arg],
                )?;
            }
            Ok(())
        }

        fn dump(&self) -> Result<Vec<u8>, String> {
            Ok(windows_policy_dump())
        }

        fn dump_host(&self) -> Result<Vec<u8>, String> {
            let path = std::env::temp_dir()
                .join(format!("liteplus-wfw-{:016x}.wfw", rand::random::<u64>()));
            let path_s = path.to_string_lossy().into_owned();
            let res = run_cmd(DUMP_TIMEOUT, "netsh", &["advfirewall", "export", &path_s]);
            let data = if res.is_ok() {
                fs::read(&path).ok().filter(|d| !d.is_empty())
            } else {
                None
            };
            let _ = fs::remove_file(&path);
            Ok(data.unwrap_or_else(windows_policy_dump))
        }

        fn restore(&self, raw: &[u8]) -> Result<(), String> {
            if raw.is_empty() {
                return Ok(());
            }
            let text = String::from_utf8_lossy(raw);
            if let Some(rest) = text.strip_prefix("POLICY ") {
                let first = rest.lines().next().unwrap_or("").trim();
                let policy = normalize_windows_policy(first);
                if policy.is_empty() {
                    return Ok(());
                }
                return run_cmd(
                    CMD_TIMEOUT,
                    "netsh",
                    &["advfirewall", "set", "allprofiles", "firewallpolicy", &policy],
                )
                .map(|_| ());
            }
            let path = std::env::temp_dir()
                .join(format!("liteplus-wfw-{:016x}.wfw", rand::random::<u64>()));
            fs::write(&path, raw).map_err(|e| e.to_string())?;
            let path_s = path.to_string_lossy().into_owned();
            let res = run_cmd(DUMP_TIMEOUT, "netsh", &["advfirewall", "import", &path_s]).map(|_| ());
            let _ = fs::remove_file(&path);
            res
        }

        fn reset_owned(&self) -> Result<(), String> {
            clear_windows_group()
        }
    }

    fn windows_policy_dump() -> Vec<u8> {
        format!("POLICY {}\n", windows_firewall_policy()).into_bytes()
    }

    fn remember_windows_policy() -> String {
        let last = get_last_windows_policy();
        if !last.is_empty() {
            return last;
        }
        if let Some(prev) = load_persist() {
            if !prev.windows_policy.is_empty() {
                return prev.windows_policy;
            }
        }
        windows_firewall_policy()
    }

    fn windows_firewall_policy() -> String {
        let Ok(out) = run_cmd(CMD_TIMEOUT, "netsh", &["advfirewall", "show", "allprofiles"]) else {
            return String::new();
        };
        for line in out.lines() {
            let pol = parse_windows_policy_line(line);
            if !pol.is_empty() {
                return pol;
            }
        }
        String::new()
    }

    fn add_windows_allow_any(stack: &str) -> Result<(), String> {
        let (name, localip) = if stack == FIREWALL_STACK_V6 {
            ("Lite Plus allow unmatched IPv6", "::/0")
        } else {
            ("Lite Plus allow unmatched IPv4", "0.0.0.0/0")
        };
        run_cmd(
            CMD_TIMEOUT,
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={name}"),
                &format!("group={WINDOWS_GROUP}"),
                "dir=in",
                "action=allow",
                "protocol=any",
                &format!("localip={localip}"),
                "profile=any",
                "enable=yes",
            ],
        )
        .map(|_| ())
    }

    fn clear_windows_group() -> Result<(), String> {
        run_cmd(
            CMD_TIMEOUT,
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("group={WINDOWS_GROUP}"),
            ],
        )
        .map(|_| ())
    }

    fn add_windows_rule(rule: &FirewallRule) -> Result<(), String> {
        let action = if rule.action == FIREWALL_ACTION_DENY {
            "block"
        } else {
            "allow"
        };
        let mut args = vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            format!("name=Lite Plus {}", rule.id),
            format!("group={WINDOWS_GROUP}"),
            "dir=in".to_string(),
            format!("action={action}"),
            format!("protocol={}", rule.protocol),
            "profile=any".to_string(),
            "enable=yes".to_string(),
        ];
        if all_ports(&rule.port) {
            args.push("localport=any".to_string());
        } else {
            args.push(format!("localport={}", rule.port));
        }
        if !rule.source.is_empty() {
            args.push(format!("remoteip={}", rule.source));
        }
        if rule.stack == FIREWALL_STACK_V6 {
            args.push("localip=::/0".to_string());
        } else {
            args.push("localip=0.0.0.0/0".to_string());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_cmd(CMD_TIMEOUT, "netsh", &refs).map(|_| ())
    }

    fn apply_windows_ping(v4: bool, v6: bool) -> Result<(), String> {
        let _ = run_cmd(
            CMD_TIMEOUT,
            "netsh",
            &["advfirewall", "firewall", "delete", "rule", "name=Lite Plus Block ICMPv4 Echo"],
        );
        let _ = run_cmd(
            CMD_TIMEOUT,
            "netsh",
            &["advfirewall", "firewall", "delete", "rule", "name=Lite Plus Block ICMPv6 Echo"],
        );
        if v4 && stack_allowed(FIREWALL_STACK_V4) {
            run_cmd(
                CMD_TIMEOUT,
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    "name=Lite Plus Block ICMPv4 Echo",
                    &format!("group={WINDOWS_GROUP}"),
                    "dir=in",
                    "action=block",
                    "protocol=icmpv4:8,any",
                ],
            )?;
        }
        if v6 && stack_allowed(FIREWALL_STACK_V6) {
            run_cmd(
                CMD_TIMEOUT,
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    "name=Lite Plus Block ICMPv6 Echo",
                    &format!("group={WINDOWS_GROUP}"),
                    "dir=in",
                    "action=block",
                    "protocol=icmpv6:128,any",
                ],
            )?;
        }
        Ok(())
    }

    fn windows_ping_blocked(family: u8) -> bool {
        let name = if family == 6 {
            "Lite Plus Block ICMPv6 Echo"
        } else {
            "Lite Plus Block ICMPv4 Echo"
        };
        run_cmd(
            CMD_TIMEOUT,
            "netsh",
            &["advfirewall", "firewall", "show", "rule", &format!("name={name}")],
        )
        .map(|out| {
            let lower = out.to_ascii_lowercase();
            lower.contains("enabled") && lower.contains("yes")
        })
        .unwrap_or(false)
    }
}

#[cfg(target_os = "windows")]
pub use imp::{
    capture_aux, current_windows_backend, probe_owned_watch, restore_aux, watch_ready,
};
